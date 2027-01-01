"""Registries of sources, WAFs and appliers; templates and queries; the newer configuration settings."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from oaw import appliers, inventory, queries, sources, waf, wizard
from oaw.config import SOURCE_KEYS, parse_config, validate_actor
from oaw.errors import ConfigError
from oaw.model import EVENT_FIELDS, REQUIRED
from oaw.sources import FIELD_TEMPLATES, File, OpenSearch, Splunk, rename_fields


def _cfg(**service: Any) -> dict[str, Any]:
    web = {"waf": "cloudflare", "source": {"type": "file", "path": "x"}, **service}
    return {"services": {"web": web}}


def test_records_are_the_only_list() -> None:
    assert set(inventory.KINDS) == set(sources.SOURCE_KINDS)
    vendor_apis = {k for k, v in sources.SOURCE_KINDS.items() if v.vendor_api}  # no query: not in the local wizard
    assert set(wizard.SIEMS) == set(sources.SOURCE_KINDS) - {"file"} - vendor_apis
    assert set(wizard.WAFS) == set(waf.REGISTRY) == set(waf.CONDITIONS)
    assert {k for k, v in wizard.WAFS.items() if v["direct"]} == set(appliers.APPLIERS)
    assert set().union(*inventory.KINDS.values()) <= SOURCE_KEYS
    assert all(w.template in FIELD_TEMPLATES for w in waf.REGISTRY.values())


def test_templates_only_use_model_fields() -> None:
    for name, field_names in FIELD_TEMPLATES.items():
        assert set(field_names) <= {*EVENT_FIELDS, "n", "sample"}, name  # the two counts a source may bring
        # AWS WAF logs have no response status: nothing is read in its place
        assert set(REQUIRED) - ({"status"} if name == "aws_logs" else set()) <= set(field_names), name
    info = {p["id"]: p for p in queries.templates()}
    assert info["cloudflare"]["verified"] and not info["cloudflare"]["notification"]
    for ident in ("akamai", "aws_alb", "cloudfront", "azure_fd", "f5_xc"):
        assert not info[ident]["verified"] and "Not verified against the product" in info[ident]["notification"]
        assert info[ident]["to_fill"]


@pytest.mark.parametrize(
    ("template", "record"),
    [
        ("akamai", {"cliIP": "1.2.3.4", "reqMethod": "GET", "reqPath": "a", "statusCode": "200", "UA": "x"}),
        (
            "aws_alb",
            {"client_ip": "1.2.3.4", "request_verb": "GET", "request_url": "https://h:443/a?b", "elb_status_code": 200},
        ),
        (
            "cloudfront",
            {"c-ip": "1.2.3.4", "cs-method": "GET", "cs-uri-stem": "/a", "sc-status": "200", "cs(User-Agent)": "x"},
        ),
        (
            "azure_fd",
            {
                "properties": {
                    "clientIp": "1.2.3.4",
                    "httpMethod": "GET",
                    "requestUri": "https://h/a",
                    "httpStatusCode": "200",
                }
            },
        ),
    ],
)
def test_each_template_reads_a_record_from_its_product(template: str, record: Mapping[str, Any]) -> None:
    r = rename_fields(record, FIELD_TEMPLATES[template])
    assert all(r[c] not in (None, "") for c in (*REQUIRED, "ip"))


@pytest.mark.parametrize("kind", ["splunk", "xsiam", "opensearch"])
def test_queries_from_the_template(kind: str) -> None:
    f = queries.query(kind, "azure_fd", "waf-*", "a.example")
    text = json.dumps(f)
    assert "properties.hostName" in text and "a.example" in text
    if kind == "opensearch":
        assert f["template"] == "azure_fd" and f["filter"] == {"term": {"properties.hostName.keyword": "a.example"}}
    if kind == "splunk":
        assert "{step}" in f["query"] and f["template"] == "normalized"
    if kind == "xsiam":
        assert "`properties.clientIp`" in f["query"]


@pytest.mark.parametrize(("index_name", "domain"), [('a" | delete', "a.example"), ("a", 'x" OR 1=1'), ("a", "a")])
def test_query_does_not_accept_free_text(index_name: str, domain: str) -> None:
    with pytest.raises(ConfigError):
        queries.query("splunk", "cloudflare", index_name, domain)


@pytest.mark.parametrize("kind", ["splunk", "xsiam", "opensearch"])
def test_investigation_query_cannot_break_out_of_quotes(kind: str) -> None:
    source = {"type": kind, **queries.query(kind, "cloudflare", "waf", "a.example")}
    conditions: dict[str, str | int] = {"ua": 'x" OR *\\`', "path": "/login", "asn": 64500, "ja4": "j4"}
    text = queries.investigate(source, FIELD_TEMPLATES["cloudflare"], conditions, 1_800_000_000, 1_800_000_600)
    assert "a.example" in text and "64500" in text and "j4" in text and "/login" in text
    assert 'x" OR' not in text and "x OR" in text
    if kind == "splunk":
        assert "earliest=1800000000 latest=1800000600" in text and "| stats" not in text and "{step}" not in text
    if kind == "xsiam":
        assert "| comp" not in text and "| limit 1000" in text
    if kind == "opensearch":
        body = json.loads(text.partition("\n")[2])
        assert text.startswith("POST /waf/_search") and len(body["query"]["bool"]["filter"]) == 6


def test_without_query_there_is_nothing_to_investigate() -> None:
    for kind in ("splunk", "file"):
        assert queries.investigate({"type": kind}, {}, {}, 0, 600) == ""


def test_template_without_domain_field_asks_for_it() -> None:
    with pytest.raises(ConfigError, match="domain field"):
        queries.query("splunk", "f5_xc", "waf", "a.example", domain_field='x" OR 1')
    assert "host_x" in queries.query("splunk", "f5_xc", "waf", "a.example", domain_field="host_x")["query"]
    assert "authority=" in queries.query("splunk", "f5_xc", "waf", "a.example")["query"]


def test_range_reading(tmp_path: Path) -> None:
    path = tmp_path / "l.jsonl"
    path.write_text("".join(json.dumps({"time": t, "path": "/"}) + "\n" for t in (10, 700, 1_900)))
    assert [t for t, _ in File({"path": str(path)}).read_range(0, 1_800, 600)] == [10, 700]

    class Fake:
        def __init__(self) -> None:
            self.forms: list[str] = []

        def lines(self, *a: Any, form: bytes = b"") -> list[dict[str, Any]]:
            self.forms.append(form.decode())
            return [{"result": {"_time": "2026-12-30T10:00:00+00:00", "n": "1"}}]

    fake = Fake()
    without = Splunk({"query": "search index=a"}, fake)  # type: ignore[arg-type]
    having = Splunk({"query": "search index=a | bin _time span={step}s | stats count AS n BY _time"}, fake)  # type: ignore[arg-type]
    assert not without.by_ranges and having.by_ranges
    ((t, _),) = having.read_range(0, 86_400, 600)
    assert t == 1_798_624_800 and "span%3D600s" in fake.forms[-1]
    list(having.read(0, 900))
    assert "span%3D900s" in fake.forms[-1]
    assert OpenSearch.by_ranges and File.by_ranges


def test_actors_in_configuration() -> None:
    actors = [
        {"asn": 64600, "note": "partner"},
        {"ua": "bingbot", "note": "search_engine", "expires": date(2027, 1, 1)},
    ]
    s = parse_config(_cfg(known_actors=actors)).services["web"]
    assert s.actors[0] == {"asn": 64600, "ua": "", "note": "partner", "expires": None}
    assert s.actors[1]["expires"] == 1_798_848_000  # end of the day, in UTC
    assert validate_actor({"asn": 64600, "ua": "Chrome/", "note": "x"})["ua"] == "Chrome/"


@pytest.mark.parametrize(
    "bad_value",
    [
        {"note": "nothing"}, {"asn": 0, "note": "x"}, {"ua": "Chrome/", "note": "x"}, {"ua": "Mozilla/5.0", "note": "x"},
        {"ua": "Safari/537.36", "note": "x"}, {"ua": "a", "note": "x"}, {"asn": 64600}, {"asn": True, "note": "x"},
        {"asn": 64600, "note": "x", "expires": "tomorrow"}, {"asn": 64600, "note": "x", "ip": "1.1.1.1"},
    ],
)  # fmt: skip
def test_invalid_actors(bad_value: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        parse_config(_cfg(known_actors=[bad_value]))


def test_new_thresholds() -> None:
    cfg = parse_config(_cfg(thresholds={"volume_factor": 5, "min_volume_excess": 1_000}))
    assert cfg.services["web"].thresholds.volume_factor == 5
    assert cfg.workers == 4 and cfg.audit == {}
    other = parse_config({**_cfg(), "workers": 2, "audit": {"syslog": "udp://siem.example:514"}})
    assert other.workers == 2 and other.audit["syslog"] == "udp://siem.example:514"
    for bad in ({"workers": 0}, {"audit": {"syslog": "siem"}}, {"audit": {"other": 1}}):
        with pytest.raises(ConfigError):
            parse_config({**_cfg(), **bad})
