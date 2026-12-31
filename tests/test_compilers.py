"""What the compilers share. The tests of each WAF are in ``tests/waf``."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from oaw.errors import ConfigError
from oaw.evaluation import table
from oaw.model import Rule
from oaw.simulator import CENTER, GO, window
from oaw.waf import compile_rule
from tests.waf import EVERYTHING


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


def test_does_not_trim_rules() -> None:
    for waf in ("akamai", "azure_fd"):
        with pytest.raises(ConfigError, match="path"):
            compile_rule(Rule.of({"asn": 1, "path": "/login"}), waf)
    with pytest.raises(ConfigError):
        compile_rule(Rule.of({"asn": 1}), "other")
