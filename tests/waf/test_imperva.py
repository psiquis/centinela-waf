from __future__ import annotations

import json
from typing import Any

import pytest

from oaw.deploy import validate_target
from oaw.errors import ConfigError
from oaw.model import Rule
from oaw.waf import CompiledRule, compile_rule
from oaw.waf.imperva import SPEC
from tests.waf import NOW

TARGET = {"site_id": "123456", "imperva_account": "7890", "site_name": "shop.example.com"}
SAMPLE = Rule.of({"asn": 64500, "ua": "python-requests/", "method": "POST", "path": "/login"})
ALWAYS = {"warn_imperva_no_expiry", "warn_imperva_syntax", "warn_imperva_matching"}


def codes(out: CompiledRule) -> set[str]:
    return {w.code for w in out.warnings}  # type: ignore[attr-defined]


def direct(r: dict[str, Any], action: str = "RULE_ACTION_ALERT") -> CompiledRule:
    """Without the validation of ``Rule``: what the compiler does with text it should never receive."""
    return SPEC.compile_rule(r, "oaw-a1b2", {"action": action, "start": NOW}, NOW)


@pytest.mark.parametrize("action", ["RULE_ACTION_ALERT", "RULE_ACTION_CAPTCHA", "RULE_ACTION_BLOCK"])
def test_exact_output_for_every_action(action: str) -> None:
    out = compile_rule(SAMPLE, "imperva", name="oaw-a1b2", options={"action": action})
    assert json.loads(out.body) == {
        "name": "oaw-a1b2",
        "action": action,
        "filter": 'ASN == 64500 & User-Agent contains "python-requests/" & Method == POST & URL contains "^/login"',
        "enabled": True,
    }
    extra = {"RULE_ACTION_CAPTCHA": {"warn_imperva_captcha"}, "RULE_ACTION_BLOCK": {"warn_imperva_block"}}
    assert out.action == action and codes(out) == ALWAYS | {"warn_imperva_path"} | extra.get(action, set())


def test_alert_is_the_default() -> None:
    assert compile_rule(SAMPLE, "imperva").action == "RULE_ACTION_ALERT"


@pytest.mark.parametrize(
    ("value", "literal"),
    [
        ('a"b', 'a\\"b'),
        ("a\\b", "a\\\\b"),
        ('x\\" | ASN != 1 & "', 'x\\\\\\" | ASN != 1 & \\"'),
        (".*+?()[]{}|^$", ".*+?()[]{}|^$"),
        ("two words", "two words"),
        ("cañón 漢", "cañón 漢"),
    ],
)
def test_hostile_text_stays_inside_the_quotes(value: str, literal: str) -> None:
    out = direct({"ua": value})
    assert json.loads(out.body)["filter"] == f'User-Agent contains "{literal}"'
    needs_warning = any(c in value for c in '"\\') or not value.isascii()
    assert ("warn_imperva_escaping" in codes(out)) == needs_warning


def test_a_long_value_is_kept_whole_and_flagged() -> None:
    out = direct({"ua": "x" * 300, "path": "/" + "y" * 100})
    expression = json.loads(out.body)["filter"]
    assert "x" * 300 in expression and "y" * 100 in expression and len(expression) > 400
    assert "warn_imperva_filter_long" in codes(out)
    assert "warn_imperva_filter_long" not in codes(direct({"ua": "x" * 300}))


def test_warnings_that_depend_on_the_values() -> None:
    assert "warn_imperva_method" in codes(direct({"method": "DELETE"}))
    assert "warn_imperva_method" not in codes(direct({"method": "GET"}))
    assert "warn_imperva_path_regex" in codes(direct({"path": "/a.php"}))
    assert "warn_imperva_path_regex" not in codes(direct({"path": "/api/"}))


def test_ja4_cannot_be_expressed() -> None:
    with pytest.raises(ConfigError):
        compile_rule(Rule.of({"ja4": "t13d1516h2_8daaf6152771_b186095e22b6"}), "imperva")


@pytest.mark.parametrize(
    "target",
    [{"site_id": "12a"}, {"site_id": "1" * 13}, {"site_name": "not a domain"}, {"imperva_account": "x"}],
)
def test_target_validation(target: dict[str, str]) -> None:
    assert validate_target("imperva", TARGET) == TARGET
    with pytest.raises(ConfigError):
        validate_target("imperva", target)
