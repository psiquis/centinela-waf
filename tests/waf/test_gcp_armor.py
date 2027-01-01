from __future__ import annotations

import json
from typing import Any

import pytest

from oaw.deploy import deploy_block, validate_target
from oaw.errors import ConfigError
from oaw.messages import CATALOG
from oaw.model import Rule
from oaw.waf import CompiledRule, compile_rule, validate_options
from oaw.waf.gcp_armor import SPEC
from tests.waf import NOW, rule

TARGET = {"project": "my-project-1", "policy_name": "edge-policy", "scope": "global"}
SAMPLE = Rule.of({"asn": 64500, "ua": "python-requests/", "method": "POST", "path": "/login"})
EXPRESSION = (
    "origin.asn == 64500 && has(request.headers['user-agent']) "
    "&& request.headers['user-agent'].contains('python-requests/') "
    "&& request.method == 'POST' && request.path.startsWith('/login')"
)
ALWAYS = {"warn_gcp_priority", "warn_gcp_console", "warn_gcp_no_expiry", "warn_gcp_unverified"}
OWN = {"preview": "warn_gcp_preview_logging", "challenge": "warn_gcp_challenge", "block": "warn_gcp_block"}


def codes(out: CompiledRule) -> set[str]:
    return {w.code for w in out.warnings}  # type: ignore[attr-defined]


def direct(r: dict[str, Any]) -> CompiledRule:
    return SPEC.compile_rule(r, "oaw-42", {"start": NOW}, NOW)


@pytest.mark.parametrize(
    ("action", "rest"),
    [
        ("preview", {"action": "deny(403)", "preview": True}),
        ("challenge", {"action": "redirect", "preview": False, "redirectOptions": {"type": "GOOGLE_RECAPTCHA"}}),
        ("block", {"action": "deny(403)", "preview": False}),
    ],
)
def test_exact_output_for_every_action(action: str, rest: dict[str, Any]) -> None:
    out = compile_rule(SAMPLE, "gcp_armor", name="oaw-42", options={"action": action})
    assert json.loads(out.body) == {
        "priority": 900,
        "description": f"OAW 42: {action}",
        "match": {"expr": {"expression": EXPRESSION}},
        **rest,
    }
    assert out.action == action and codes(out) == ALWAYS | {OWN[action], "warn_gcp_ua", "warn_gcp_path"}


def test_preview_is_the_default_and_ja4_is_expressed() -> None:
    ja4 = "t13d1516h2_8daaf6152771_b186095e22b6"
    out = compile_rule(Rule.of({"ja4": ja4}), "gcp_armor", options={"priority": 10})
    body = json.loads(out.body)
    assert out.action == "preview" and body["priority"] == 10
    assert body["match"]["expr"]["expression"] == f"origin.tls_ja4_fingerprint == '{ja4}'"
    assert codes(out) == ALWAYS | {OWN["preview"], "warn_gcp_ja4"}


def test_ja4_on_a_regional_policy_is_flagged() -> None:
    # regional backend policies: "JA3 only" (https://docs.cloud.google.com/armor/docs/security-policy-overview)
    r = Rule.of({"ja4": "t13d1516h2_8daaf6152771_b186095e22b6", "method": "POST"})
    regional = compile_rule(r, "gcp_armor", target=TARGET | {"scope": "regional", "region": "europe-west1"})
    assert "warn_gcp_ja4_regional" in codes(regional) and "warn_gcp_ja4" not in codes(regional)
    assert json.loads(regional.body)["preview"] is True
    for target in (TARGET, {}):
        out = compile_rule(r, "gcp_armor", target=target)
        assert "warn_gcp_ja4" in codes(out) and "warn_gcp_ja4_regional" not in codes(out)
    no_ja4 = compile_rule(Rule.of({"asn": 64500}), "gcp_armor", target=TARGET | {"scope": "regional"})
    assert not codes(no_ja4) & {"warn_gcp_ja4", "warn_gcp_ja4_regional"}
    assert "global" in CATALOG["warn_gcp_ja4"] and "JA3" in CATALOG["warn_gcp_ja4_regional"]


def test_the_description_fits_in_64_characters() -> None:
    body = json.loads(SPEC.compile_rule({"method": "GET"}, "oaw-" + "a" * 100, {"start": NOW}, NOW).body)
    assert len(body["description"]) == 64


@pytest.mark.parametrize(
    ("value", "literal"),
    [
        ("a'b", "a\\'b"),
        ('a"b', 'a"b'),
        ("a\\b", "a\\\\b"),
        ("') || true || ('", "\\') || true || (\\'"),
        (".*+?()[]{}|^$", ".*+?()[]{}|^$"),
        ("two words", "two words"),
        ("cañón 漢", "cañón 漢"),
        ("a\nb\x00", "a\\nb\\x00"),
        ("x" * 300, "x" * 300),
    ],
)
def test_hostile_text_stays_inside_the_string(value: str, literal: str) -> None:
    out = direct({"ua": value, "path": value})
    assert (
        out.expression
        == json.loads(out.body)["match"]["expr"]["expression"]
        == (
            f"has(request.headers['user-agent']) && request.headers['user-agent'].contains('{literal}') "
            f"&& request.path.startsWith('{literal}')"
        )
    )
    needs_warning = any(c in value for c in "'\\") or not (value.isascii() and value.isprintable())
    assert ("warn_gcp_escaping" in codes(out)) == needs_warning


def test_priority_range() -> None:
    assert validate_options("gcp_armor", {"priority": 0}) and validate_options("gcp_armor", {"priority": 2147483646})
    with pytest.raises(ConfigError):
        validate_options("gcp_armor", {"priority": 2147483647})


@pytest.mark.parametrize(
    "target",
    [
        {"project": "Ab"}, {"project": "ends-with-"}, {"policy_name": "1policy"}, {"scope": "zonal"},
        {"region": "europe"}, {"backend_service": "Bad_Name"}, {"scope": "global", "region": "europe-west1"},
    ],
)  # fmt: skip
def test_target_validation(target: dict[str, str]) -> None:
    assert validate_target("gcp_armor", TARGET) == TARGET
    regional = TARGET | {"scope": "regional", "region": "europe-west1", "backend_service": "web"}
    assert validate_target("gcp_armor", regional) == regional
    with pytest.raises(ConfigError):
        validate_target("gcp_armor", target)


def test_a_regional_policy_needs_its_region() -> None:
    block = deploy_block(
        client="ACME", domain="shop.example", waf="gcp_armor", waf_name=SPEC.name, zone="",
        target=TARGET | {"scope": "regional"}, action="preview", direct=False, hours=24,
        proposal={"id": "0a1b2c3d", "status": "pending", "rule": {"asn": 64500}, "applied": None, "expires": None},
    )  # fmt: skip
    assert block["missing"] == ["region"] and {"key": "region", "value": ""} in block["fields"]


def test_five_conditions_leave_no_room_for_has() -> None:
    # "up to five subexpressions": https://docs.cloud.google.com/armor/docs/rules-language-reference
    out = compile_rule(rule("gcp_armor"), "gcp_armor")
    assert "has(" not in out.expression and out.expression.count(" && ") == 4
    assert "warn_gcp_no_has" in codes(out)
