"""The two pages in two languages, the deployment target wherever a proposal is told, and the static demo."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from centinela import __version__, messages
from centinela.cli import main
from centinela.compilers import REGISTRY
from centinela.deploy import TARGETS, deploy_block, filled, lines, validate_target
from centinela.errors import ConfigError
from centinela.model import Rule
from centinela.notifications import Remote
from centinela.store import APPROVED, EXPIRED, LEGITIMATE, PENDING, Store
from tests.test_server import DATA, SetupSession, demo  # noqa: F401 - "demo" is a fixture

ROOT = Path(__file__).resolve().parents[1]
PAGES = ROOT / "src" / "centinela"
ENTRY = re.compile(r'^    "([A-Za-z0-9_.\-]+)": (".*"),?$', re.M)


def texts(page: str, lang: str) -> dict[str, str]:
    source = (PAGES / page).read_text(encoding="utf-8")
    english, spanish = source.index("\n  en: {\n"), source.index("\n  es: {\n")
    assert english < spanish
    block = source[english:spanish] if lang == "en" else source[spanish : source.index("\n};", spanish)]
    found = ENTRY.findall(block)
    assert len(found) == len(dict(found)), "a key is written twice"
    return dict(found)


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_both_languages_have_the_same_texts(page: str) -> None:
    english, spanish = texts(page, "en"), texts(page, "es")
    assert len(english) > 300
    assert set(english) - set(spanish) == set(), "missing in Spanish"
    assert set(spanish) - set(english) == set(), "missing in English"
    for key, text in english.items():
        holes = set(re.findall(r"\{[a-z_]+\}", text))
        assert holes == set(re.findall(r"\{[a-z_]+\}", spanish[key])), key


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_every_server_code_is_translated(page: str) -> None:
    spanish = texts(page, "es")
    assert {f"server.{code}" for code in messages.CATALOG} - set(spanish) == set()


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_the_english_texts_of_the_pages_are_those_of_the_server(page: str) -> None:
    english = texts(page, "en")
    differ = {c for c, text in messages.CATALOG.items() if json.loads(english[f"server.{c}"]) != text}
    assert differ == set()


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_every_text_the_page_asks_for_exists(page: str) -> None:
    source = (PAGES / page).read_text(encoding="utf-8")
    asked = set(re.findall(r'\b(?:t|counted)\("([A-Za-z0-9_.\-]+)"(?=[,)])', source))
    english = source[source.index("\n  en: {\n") : source.index("\n  es: {\n")]
    defined = set(re.findall(r'^    "([^"]+)":', english, re.M))  # plurals too
    assert len(asked) > 100 and asked - defined == set()


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_pages_are_self_contained(page: str) -> None:
    source = (PAGES / page).read_text(encoding="utf-8")
    assert "innerHTML" not in source and "prompt(" not in source and "alert(" not in source
    assert not re.search(r"<[^>]+\s(on[a-z]+|style)=", source.split("<script")[0])
    assert not re.search(r"<(script|link|img|iframe)[^>]+(src|href)=[\"']?https?:", source)


# --- the deployment target -------------------------------------------------------

AWS = {"account_id": "123456789012", "web_acl": "blog-acl", "scope": "REGIONAL", "region": "eu-west-1"}
GOOD = {
    "cloudflare": {"zone_name": "shop.example"},
    "aws": AWS,
    "azure_fd": {"subscription": "prod", "resource_group": "rg-edge", "policy": "EdgePolicy"},
    "akamai": {"security_config": "Production", "security_policy": "pol_1", "contract": "C-1"},
    "f5_xc": {"tenant": "acme", "namespace": "prod", "load_balancer": "web-lb"},
}


def test_every_waf_has_a_target_and_a_path() -> None:
    assert set(TARGETS) == set(REGISTRY) == set(GOOD)
    for waf, target in GOOD.items():
        assert validate_target(waf, target) == target
        assert f"deploy_path_{waf}" in messages.CATALOG
    assert validate_target("aws", None) == {}
    assert validate_target("aws", {"web_acl": "  "}) == {}


@pytest.mark.parametrize(
    "waf, target",
    [
        ("aws", {"scope": "GLOBAL"}),
        ("aws", {"region": "Ireland"}),
        ("aws", {"zone_name": "shop.example"}),
        ("aws", {"scope": "CLOUDFRONT", "region": "eu-west-1"}),
        ("aws", {"region": "eu-west-1", "arn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/a/b"}),
        ("aws", {"scope": "REGIONAL", "arn": "arn:aws:wafv2:us-east-1:123456789012:global/webacl/a/b"}),
        ("cloudflare", {"zone_name": "not a domain"}),
        ("f5_xc", {"namespace": "Prod Space"}),
        ("akamai", {"security_config": 7}),
        ("akamai", "production"),
    ],
)
def test_bad_targets_are_refused(waf: str, target: Any) -> None:
    with pytest.raises(ConfigError):
        validate_target(waf, target)


def block(waf: str, target: dict[str, str] | None = None, *, direct: bool = False, **proposal: Any) -> dict[str, Any]:
    proposal = {"status": PENDING, "rule": {"asn": 64500}, "applied": None, "expires": None, **proposal}
    action = {"cloudflare": "log", "aws": "Count", "azure_fd": "Log", "akamai": "alert", "f5_xc": "NEXT_POLICY"}[waf]
    return deploy_block(
        client="ACME", domain="shop.example", waf=waf, waf_name=REGISTRY[waf].name, zone="", target=target or {},
        action=action, direct=direct, proposal=proposal, hours=24,
    )  # fmt: skip


def test_what_is_missing_is_said_and_not_invented() -> None:
    assert block("cloudflare")["missing"] == ["zone_name", "zone_id"]
    assert block("aws")["missing"] == ["account_id", "web_acl", "scope", "region"]
    assert block("azure_fd")["missing"] == ["subscription", "resource_group", "policy"]
    assert block("azure_fd", GOOD["azure_fd"])["missing"] == []
    assert all(x["value"] == "" for x in block("akamai")["fields"])
    assert filled(block("aws", AWS)) == "account_id=123456789012; web_acl=blog-acl; scope=REGIONAL; region=eu-west-1"
    text = "\n".join(lines(block("aws")))
    assert "Deploy to:" in text and "Not filled in for this service: Account ID, Web ACL, Scope, Region" in text


def test_only_cloudflare_is_ever_created_by_centinela() -> None:
    assert block("cloudflare", direct=True)["how"]["code"] == "deploy_how_centinela"
    assert block("cloudflare")["how"]["code"] == "deploy_how_cloudflare"
    assert (
        "the real Cloudflare API has only been seen to refuse it" in block("cloudflare", direct=True)["how"]["message"]
    )
    for waf in ("aws", "azure_fd", "akamai", "f5_xc"):
        assert block(waf)["how"]["code"] == "deploy_how_manual"
    assert block("aws", rule=None)["how"]["code"] == "deploy_how_no_rule"


def test_who_removes_the_rule_and_when() -> None:
    def removal(**more: Any) -> str:
        return str(block("aws", **more)["removal"]["code"])

    by_hand = {"manual": True}
    assert removal() == "deploy_remove_after_approval"
    assert removal(rule=None) == "deploy_remove_no_rule"
    assert removal(status=APPROVED, expires=2_000_000_000) == "deploy_remove_by_hand"
    assert removal(status=LEGITIMATE) == "deploy_remove_closed"
    assert removal(status=EXPIRED, applied=by_hand) == "deploy_remove_now_manual"
    centinela = block("cloudflare", direct=True, status=APPROVED, applied={"id": "x"}, expires=2_000_000_000)
    assert centinela["removal"]["code"] == "deploy_remove_centinela"
    gone = block("cloudflare", status=LEGITIMATE, applied={"id": "x"})
    assert gone["removal"]["code"] == "deploy_remove_now_centinela"


# --- the same block everywhere ----------------------------------------------------


def proposal_in(m: SetupSession, service: str, rule: dict[str, Any]) -> str:
    db = m.db()
    try:
        tenant = service.partition("/")[0]
        return db.create_proposal(service, 600, "alert_with_rule", "d", Rule.of(rule), dict(DATA), tenant=tenant)
    finally:
        db.close()


def test_the_block_travels_with_the_proposal(demo: SetupSession) -> None:  # noqa: F811
    admin = demo.nav("admin")
    pid = proposal_in(demo, "globex/blog", {"asn": 64500})
    detail = admin.get(f"/api/proposals/{pid}")[1]
    to = detail["deploy_to"]
    assert (to["client"], to["domain"], to["waf_name"]) == ("Globex", "blog.example", "Cloudflare")
    assert {x["key"]: x["value"] for x in to["fields"]}["zone_name"] == "blog.example"
    assert to["how"]["code"] == "deploy_how_cloudflare" and detail["rule"]["body"]
    (row,) = [x for x in admin.get("/api/queue?tenant=globex&per_page=200")[1]["proposals"] if x["id"] == pid]
    assert row["deploy_to"] == to
    status_code, _, body = admin.raw("GET", "/api/report?tenant=globex")
    assert status_code == 200
    (line,) = [x for x in csv.DictReader(io.StringIO(body)) if x["id"] == pid]
    assert line["client"] == "Globex" and line["domain"] == "blog.example" and "blog.example" in line["target"]
    assert line["console_path"] and line["removal"] and line["initial_action"] == "managed_challenge"


def test_the_notifications_carry_the_block() -> None:
    p = {
        "id": "0a1b2c3d", "service": "acme/shop", "tenant": "acme", "window_start": 600, "status": PENDING,
        "decision": "alert_without_rule", "data": dict(DATA), "expires": None, "rule": None, "times": 1,
        "priority": 2, "deploy_to": block("aws", AWS),
    }  # fmt: skip
    for kind in ("slack", "teams", "webhook"):
        channel = Remote({"type": kind, "url_env": "U"}, {"U": "https://hooks.example/x"})
        sent = str(channel._body(p, None))
        assert "blog-acl" in sent, kind


def test_show_prints_the_block(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "centinela.toml"
    path.write_text(
        f'database = "{tmp_path}/a.db"\n[services.web]\nwaf = "akamai"\nsource = {{ type = "file", path = "x" }}\n'
        'target = { security_config = "Production" }\n'
    )
    db = Store(tmp_path / "a.db")
    with db.transaction():
        pid = db.create_proposal("web", 600, "alert_with_rule", "d", Rule.of({"asn": 64500}), dict(DATA))
    db.close()
    assert main(["-c", str(path), "show", pid]) == 0
    out = capsys.readouterr().out
    assert "Deploy to:" in out and "Security configuration: Production" in out
    assert "Not filled in for this service: Security policy ID" in out


def test_overview_counts_only_what_the_user_sees(demo: SetupSession) -> None:  # noqa: F811
    proposal_in(demo, "acme/shop", {"asn": 64501})
    admin = {x["id"]: x for x in demo.nav("admin").get("/api/overview")[1]["tenants"]}
    assert set(admin) == {"acme", "globex"}
    assert sum(admin["acme"]["pending"].values()) >= 1 and admin["acme"]["oldest_pending"]
    assert admin["acme"]["services"]["total"] == 2
    assert [x["id"] for x in demo.nav("lucia").get("/api/overview")[1]["tenants"]] == ["globex"]
    assert demo.nav().get("/api/overview")[0] == 401


def test_a_connection_says_whether_it_has_been_tried(demo: SetupSession) -> None:  # noqa: F811
    admin = demo.nav("admin")
    path = "/api/tenants/acme/connections"

    def check() -> str:
        (c,) = [x for x in admin.get(path)[1]["connections"] if x["id"] == "cf"]
        return str(c["check"]["state"])

    assert admin.post(f"{path}/cf/test", {})[0] == 200
    assert check() == "verified"
    assert (
        admin.post(f"{path}/cf", {"data": {"pause": 0, "url": admin.get(path)[1]["connections"][0]["data"]["url"]}})[0]
        == 200
    )
    assert check() == "unverified"


# --- the static demo -------------------------------------------------------------


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> str:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import build_static_demo
    finally:
        sys.path.pop(0)
    out = tmp_path_factory.mktemp("demo") / "index.html"
    build_static_demo.build(out)
    return out.read_text(encoding="utf-8")


def test_the_committed_demo_is_what_the_sources_build(built: str) -> None:
    """Also that it is reproducible: the file in the repository was built at another time and by another process."""
    committed = (ROOT / "docs" / "demo" / "index.html").read_text(encoding="utf-8")
    assert built == committed, "run: python tools/build_static_demo.py"


def test_the_demo_loads_nothing(built: str) -> None:
    assert "innerHTML" not in built
    assert "connect-src 'none'" in built and "default-src 'none'" in built
    assert not re.search(r"<(script|link|img|iframe|source)[^>]+(src|href)=[\"']?(https?:)?//", built)
    assert not re.search(r"@import|url\(\s*[\"']?(https?:)?//|XMLHttpRequest|WebSocket|EventSource|sendBeacon", built)
    assert 'nonce="NONCE"' not in built


def test_the_demo_data_is_made_up(built: str) -> None:
    data = built[built.index("const DEMO_DATA = ") : built.index("window.CENTINELA_STATIC_DEMO")]
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", data))
    assert hosts and all(h.endswith((".example", ".example.com")) for h in hosts), hosts
    assert not re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", data), "an IP address"
    asns = {int(x) for x in re.findall(r'"asn":(\d+)', data)} - {0}
    assert asns and all(64496 <= x <= 64511 or 65536 <= x <= 65551 for x in asns), asns


@pytest.mark.parametrize("command", ["oaw", "centinela"])
def test_both_commands_say_the_product_name(
    command: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", [f"/usr/bin/{command}"])
    for option, expected in (("--version", f"Open Autonomous WAF {__version__}\n"), ("--help", f"usage: {command} ")):
        with pytest.raises(SystemExit):
            main([option])
        assert capsys.readouterr().out.startswith(expected)
