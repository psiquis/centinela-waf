from __future__ import annotations

import json
import re
from typing import Any

import pytest

from oaw.deploy import deploy_block, validate_target
from oaw.errors import ConfigError
from oaw.model import Rule
from oaw.waf import CompiledRule, compile_rule
from oaw.waf.imperva import SPEC
from tests.waf import NOW

TARGET = {"site_id": "123456", "imperva_account": "7890", "site_name": "shop.example.com"}
SAMPLE = Rule.of({"asn": 64500, "method": "POST"})
ALWAYS = {"warn_imperva_no_expiry", "warn_imperva_matching"}
JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"


def codes(out: CompiledRule) -> set[str]:
    return {w.code for w in out.warnings}  # type: ignore[attr-defined]


def direct(r: dict[str, Any], action: str = "RULE_ACTION_ALERT") -> CompiledRule:
    """Without the validation of ``Rule``: what the compiler does with text it should never receive."""
    return SPEC.compile_rule(r, "oaw-a1b2", {"action": action, "start": NOW}, NOW)


@pytest.mark.parametrize("action", ["RULE_ACTION_ALERT", "RULE_ACTION_CAPTCHA", "RULE_ACTION_BLOCK"])
def test_exact_output_for_every_action(action: str) -> None:
    out = compile_rule(SAMPLE, "imperva", name="oaw-a1b2", options={"action": action})
    assert json.loads(out.body) == {
        "name": "oaw_a1b2",
        "action": action,
        "filter": "ASN == 64500 & Method == POST",
        "enabled": True,
    }
    assert out.expression == "ASN == 64500 & Method == POST"
    extra = {"RULE_ACTION_CAPTCHA": {"warn_imperva_captcha"}, "RULE_ACTION_BLOCK": {"warn_imperva_block"}}
    assert out.action == action and codes(out) == ALWAYS | extra.get(action, set())


def test_alert_is_the_default() -> None:
    assert compile_rule(SAMPLE, "imperva").action == "RULE_ACTION_ALERT"


@pytest.mark.parametrize("name", ["oaw-3f2a9c1b", 'oaw-a"b\\c d/(x)\u00f1'])
def test_the_name_is_one_imperva_takes_and_the_sheet_shows_it(name: str) -> None:
    # "Only alphanumeric, space, period, and underscore characters are allowed":
    # https://docs-cybersec.thalesgroup.com/bundle/cloud-application-security/page/rules/create-rule.htm
    shown = json.loads(compile_rule(SAMPLE, "imperva", name=name).body)["name"]
    assert re.fullmatch(r"[A-Za-z0-9 ._]+", shown) and shown == SPEC.rule_name(name)
    block = deploy_block(
        client="ACME", domain="shop.example", waf="imperva", waf_name=SPEC.name, zone="", target=TARGET,
        action="RULE_ACTION_ALERT", direct=False, hours=24,
        proposal={"id": name.removeprefix("oaw-"), "status": "pending", "rule": {"asn": 64500}},
    )  # fmt: skip
    assert block["rule_name"] == shown


@pytest.mark.parametrize("condition", [{"ua": "python-requests/"}, {"path": "/login"}, {"ja4": JA4}])
def test_what_is_not_expressed_with_the_same_meaning(condition: dict[str, str]) -> None:
    # ua and path: Imperva ignores letter case and the replay does not, so the rule would be wider
    with pytest.raises(ConfigError):
        compile_rule(Rule.of(condition), "imperva")
    assert set(condition).isdisjoint(SPEC.conditions)


def test_methods_the_examples_do_not_show_are_flagged() -> None:
    assert "warn_imperva_method" in codes(direct({"method": "DELETE"}))
    assert "warn_imperva_method" not in codes(direct({"method": "GET"}))


@pytest.mark.parametrize(
    "target",
    [{"site_id": "12a"}, {"site_id": "1" * 13}, {"site_name": "not a domain"}, {"imperva_account": "x"}],
)
def test_target_validation(target: dict[str, str]) -> None:
    assert validate_target("imperva", TARGET) == TARGET
    with pytest.raises(ConfigError):
        validate_target("imperva", target)
