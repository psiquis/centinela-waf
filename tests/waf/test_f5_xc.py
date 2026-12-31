from __future__ import annotations

import json
import re
from datetime import datetime

import pytest

from oaw.messages import CATALOG
from oaw.model import Rule
from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from oaw.waf.f5_xc import SPEC
from tests.waf import NOW, rule

TARGET = {"tenant": "acme", "namespace": "prod", "load_balancer": "web-lb", "service_policy": "web-policy"}

# Field names: rule_list.rules.spec of the Terraform provider's volterra_service_policy and F5's API sample;
# actions and Log Rule Evaluation: https://docs.f5.com/distributed-cloud/how-to/app-security/service-policy/
# This pins what is generated, not that F5 accepts it


@pytest.mark.parametrize("action", ["NEXT_POLICY", "DENY"])
def test_the_exact_rule(action: str) -> None:
    out = compile_rule(rule("f5_xc"), "f5_xc", name="oaw-1", now=NOW, options={"action": action})
    assert json.loads(out.body) == {
        "metadata": {"name": "oaw-1"},
        "spec": {
            "action": action,
            "expiration_timestamp": "2027-01-02T00:00:00Z",
            "waf_action": {"none": {}},
            "any_client": {},
            "any_ip": {},
            **({"log_rule_evaluation": True} if action == "NEXT_POLICY" else {}),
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


def test_without_an_asn_any_is_chosen_and_the_default_only_observes() -> None:
    spec = json.loads(compile_rule(Rule.of({"ua": "curl/"}), "f5_xc").body)["spec"]
    assert spec["any_asn"] == {} and "asn_list" not in spec
    assert spec["action"] == "NEXT_POLICY" and spec["log_rule_evaluation"] is True


def test_the_single_source_items_are_named() -> None:
    text = CATALOG["warn_f5_unverified_json"]
    for name in ("log_rule_evaluation", "NEXT_POLICY", "ja4_tls_fingerprint", "challenge_action"):
        assert name in text
    # challenge_action: required for the Terraform provider, absent from the API sample, values on no page read
    assert "challenge_action" not in compile_rule(rule("f5_xc"), "f5_xc").body


def test_next_policy_side_effect_is_told() -> None:
    for text in (CATALOG["warn_f5_log_rule_evaluation"], CATALOG["deploy_effect_f5_log"]):
        assert "skip" in text and "DENY rules" in text
