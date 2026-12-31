from __future__ import annotations

import json
import re
from datetime import datetime

import pytest

from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from oaw.waf.f5_xc import SPEC
from tests.waf import NOW, rule

TARGET = {"tenant": "acme", "namespace": "prod", "load_balancer": "web-lb", "service_policy": "web-policy"}

# https://docs.f5.com/distributed-cloud/how-to/app-security/service-policy/ (the JSON names are not from the
# API reference, which could not be read: this pins what is generated, not that F5 accepts it)


@pytest.mark.parametrize("action", ["NEXT_POLICY", "DENY"])
def test_the_exact_rule(action: str) -> None:
    out = compile_rule(rule("f5_xc"), "f5_xc", name="oaw-1", now=NOW, options={"action": action})
    assert json.loads(out.body) == {
        "metadata": {"name": "oaw-1"},
        "spec": {
            "action": action,
            "expiration_timestamp": "2027-01-02T00:00:00Z",
            "ja4_tls_fingerprint": {"exact_values": [GO]},
            "asn_list": {"as_numbers": [CENTER[0]]},
            "headers": [{"name": "User-Agent", "item": {"regex_values": [".*Chrome/.*"]}}],
            "http_method": {"methods": ["GET"]},
            "path": {"prefix_values": ["/api/"]},
        },
    }
    first = {"NEXT_POLICY": ["warn_f5_log_rule_evaluation"], "DENY": ["warn_f5_deny", "warn_f5_deny_test_first"]}
    assert [w.code for w in out.warnings] == [
        *first[action], "warn_f5_one_rule_policy", "warn_f5_unverified_json", "warn_f5_ua_case",
    ]  # fmt: skip


def test_hostile_text_is_a_literal_in_the_regular_expression() -> None:
    hostile = 'a"b\\c d.*+?()|[]{}^$ /-\u00f1'
    spec = json.loads(SPEC.compile_rule({"ua": hostile}, "oaw", {"start": NOW}, datetime(2027, 1, 2)).body)["spec"]
    pattern = spec["headers"][0]["item"]["regex_values"][0]
    assert pattern == '.*a"b\\\\c d\\.\\*\\+\\?\\(\\)\\|\\[\\]\\{\\}\\^\\$ /-\u00f1.*'
    assert re.fullmatch(pattern, f"x {hostile} y")
