"""The rules are validated against the schemas the vendors publish, where they exist."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

import botocore.session
import pytest
from azure.mgmt.frontdoor import models as az
from botocore.validate import ParamValidator

from centinela.compilers import CONDITIONS, compile_rule
from centinela.errors import ConfigError
from centinela.evaluation import table
from centinela.model import Rule
from centinela.simulator import CENTER, GO, window

EVERYTHING = {"ja4": GO, "asn": CENTER[0], "ua": "Chrome/", "method": "GET", "path": "/api/"}
NOW = datetime(2027, 1, 1, tzinfo=UTC)


def rule(waf: str) -> Rule:
    return Rule.of({k: v for k, v in EVERYTHING.items() if k in CONDITIONS[waf]})


def test_aws_matches_the_botocore_schema() -> None:
    r = json.loads(compile_rule(rule("aws"), "aws").body)
    api = botocore.session.get_session().get_service_model("wafv2")
    report = ParamValidator().validate(r, api.shape_for("Rule"))
    assert not report.has_errors(), report.generate_report()
    assert r["Action"] == {"Count": {}}
    one = json.loads(compile_rule(Rule.of({"asn": 1}), "aws").body)
    assert "AndStatement" not in one["Statement"]


def test_azure_matches_the_sdk() -> None:
    r = json.loads(compile_rule(rule("azure_fd"), "azure_fd").body)
    assert re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", r["name"]) and r["action"] == az.ActionType.LOG.value
    variables, operators = {v.value for v in az.MatchVariable}, {v.value for v in az.Operator}
    for c in r["matchConditions"]:
        assert c["matchVariable"] in variables and c["operator"] in operators
        assert all(isinstance(v, str) for v in c["matchValue"])


def _cloudflare(expr: str, e: dict[str, Any]) -> bool:
    field_names = {"cf.bot_management.ja4": e["ja4"], "ip.src.asnum": e["asn"], "http.request.method": e["method"],
              "http.user_agent": e["ua"], "http.request.uri.path": e["path"]}  # fmt: skip
    for share_part in expr.strip("()").split(" and "):
        if m := re.fullmatch(r'starts_with\((\S+), "(.*)"\)?', share_part):
            ok = field_names[m[1]].startswith(m[2])
        else:
            field_name, op, value = share_part.split(" ", 2)
            value = json.loads(value)
            ok = field_names[field_name] == value if op == "eq" else value in field_names[field_name]
        if not ok:
            return False
    return True


def _aws(s: dict[str, Any], e: dict[str, Any]) -> bool:
    if "AndStatement" in s:
        return all(_aws(x, e) for x in s["AndStatement"]["Statements"])
    if "AsnMatchStatement" in s:
        return e["asn"] in s["AsnMatchStatement"]["AsnList"]
    b = s["ByteMatchStatement"]
    field_name = {"JA4Fingerprint": "ja4", "Method": "method", "SingleHeader": "ua", "UriPath": "path"}[
        next(iter(b["FieldToMatch"]))
    ]
    v, x = b["SearchString"], e[field_name]
    return {"EXACTLY": x == v, "CONTAINS": v in x, "STARTS_WITH": x.startswith(v)}[b["PositionalConstraint"]]


@pytest.mark.parametrize(
    "cond",
    [
        {"ja4": GO, "asn": CENTER[0]},
        {"ua": "Safari/", "method": "GET"},
        {"path": "/api/"},
        {"path": "/login", "method": "POST"},
        EVERYTHING,
    ],
)
def test_what_was_tested_is_what_gets_copied(cond: dict[str, Any]) -> None:
    """The compiled rule selects exactly the same requests as the check against the history."""
    evs = window("scanner", 21)
    r = Rule.of(cond)
    expected = [bool(table([e]).mask(r)[0]) for e in evs]
    assert table(evs).n[table(evs).mask(r)].sum() == sum(expected)  # and repeated requests add up
    expr = compile_rule(r, "cloudflare").body
    assert [_cloudflare(expr, e) for e in evs] == expected
    st = json.loads(compile_rule(r, "aws").body)["Statement"]
    assert [_aws(st, e) for e in evs] == expected


def test_f5_and_akamai_expire() -> None:
    f5 = json.loads(compile_rule(rule("f5_xc"), "f5_xc", now=NOW).body)["spec"]
    assert f5["expiration_timestamp"] == "2027-01-02T00:00:00Z" and f5["path"] == {"prefix_values": ["/api/"]}
    assert f5["ja4_tls_fingerprint"] == {"exact_values": [GO]} and f5["asn_list"] == {"as_numbers": [CENTER[0]]}
    ak = compile_rule(rule("akamai"), "akamai", now=NOW, options={"asn_lists": {str(CENTER[0]): "123_ASN"}})
    d = json.loads(ak.body)
    assert d["effectiveTimePeriod"] == {"startDate": "2027-01-01T00:00:00Z", "endDate": "2027-01-02T00:00:00Z"}
    assert {"type": "clientListMatch", "positiveMatch": True, "value": ["123_ASN"]} in d["conditions"]
    assert any("client list" in a for a in compile_rule(rule("akamai"), "akamai").warnings)


def test_does_not_trim_rules() -> None:
    for waf in ("akamai", "azure_fd"):
        with pytest.raises(ConfigError, match="path"):
            compile_rule(Rule.of({"asn": 1, "path": "/login"}), waf)
    with pytest.raises(ConfigError):
        compile_rule(Rule.of({"asn": 1}), "other")
