from __future__ import annotations

import json
from typing import Any

import pytest

from oaw.deploy import validate_target
from oaw.errors import ConfigError
from oaw.model import METHODS, Rule
from oaw.waf import CompiledRule, compile_rule
from oaw.waf.fastly import SPEC
from tests.waf import NOW

TARGET = {"workspace_id": "Am2qjXkgamuYp3u54rQkLD"}
SAMPLE = Rule.of({"ua": "python-requests/", "method": "POST", "path": "/login"})
ALWAYS = {"warn_fastly_workspace", "warn_fastly_expiry", "warn_fastly_case"}
OWN = {
    "add_signal": "warn_fastly_signal",
    "browser_challenge": "warn_fastly_challenge",
    "block": "warn_fastly_block",
}
STEPS = {
    "add_signal": {"type": "add_signal", "signal": "site.oaw-a1b2"},
    "browser_challenge": {"type": "browser_challenge", "allow_interactive": False},
    "block": {"type": "block"},
}


def codes(out: CompiledRule) -> set[str]:
    return {w.code for w in out.warnings}  # type: ignore[attr-defined]


def direct(r: dict[str, Any]) -> CompiledRule:
    return SPEC.compile_rule(r, "oaw-a1b2", {"start": NOW}, NOW)


@pytest.mark.parametrize("action", list(STEPS))
def test_exact_output_for_every_action(action: str) -> None:
    out = compile_rule(SAMPLE, "fastly", name="oaw-a1b2", options={"action": action}, now=NOW, hours=12)
    assert json.loads(out.body) == {
        "type": "request",
        "scope": {"type": "workspace", "applies_to": ["<WORKSPACE_ID>"]},
        "description": "OAW a1b2",
        "enabled": True,
        "group_operator": "all",
        "request_logging": "sampled",
        "expires_at": "2027-01-01T12:00:00Z",
        "conditions": [
            {"type": "single", "field": "user_agent", "operator": "contains", "value": "python-requests/"},
            {"type": "single", "field": "method", "operator": "equals", "value": "POST"},
            {"type": "single", "field": "path", "operator": "like", "value": "/login*"},
        ],
        "actions": [STEPS[action]],
    }
    assert out.action == action
    assert codes(out) == ALWAYS | {OWN[action], "warn_fastly_ua_field", "warn_fastly_path"}


def test_the_signal_to_create_is_named() -> None:
    out = compile_rule(SAMPLE, "fastly", name="oaw-a1b2")
    assert out.action == "add_signal"
    text = next(w for w in out.warnings if w.code == "warn_fastly_signal")  # type: ignore[attr-defined]
    assert '"oaw-a1b2"' in text and "site.oaw-a1b2" in text
    long_name = SPEC.compile_rule({"method": "GET"}, "oaw-" + "a" * 40, {"start": NOW}, NOW)
    assert json.loads(long_name.body)["actions"][0]["signal"] == "site." + ("oaw-" + "a" * 40)[:25]


@pytest.mark.parametrize(
    "value", ['a"b', "a\\b", '"}], "enabled": false', ".*+?()[]{}|^$", "two words", "cañón 漢", "x" * 300]
)
def test_hostile_text_is_a_json_string_and_literal_in_the_glob(value: str) -> None:
    body = json.loads(direct({"ua": value, "path": "/" + value}).body)
    assert body["enabled"] is True and len(body["conditions"]) == 2
    ua, path = (c["value"] for c in body["conditions"])
    assert ua == value  # "contains" is not a glob
    assert path.endswith("*")
    literal, escaped = "", iter(path[:-1])
    for c in escaped:  # undoing the escaping gives back the value, and no metacharacter is left bare
        if c == "\\":
            c = next(escaped)
        else:
            assert c not in "*?[]{}"
        literal += c
    assert literal == "/" + value


def test_glob_metacharacters_exactly() -> None:
    path = json.loads(direct({"path": "/a*b?[c]{d}\\"}).body)["conditions"][0]["value"]
    assert path == "/a\\*b\\?\\[c\\]\\{d\\}\\\\*"


@pytest.mark.parametrize("method", sorted(METHODS))
def test_only_the_documented_methods(method: str) -> None:
    expressible = method not in ("OPTIONS", "CONNECT")
    assert SPEC.accepts("method", method) == expressible
    r = Rule.of({"method": method, "path": "/x"})
    if expressible:
        assert compile_rule(r, "fastly").body
    else:
        with pytest.raises(ConfigError) as e:
            compile_rule(r, "fastly")
        assert e.value.public.code == "waf_condition_not_expressible"  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "r", [{"asn": 64500}, {"ja4": "t13d1516h2_8daaf6152771_b186095e22b6"}, {"asn": 64500, "path": "/x"}]
)
def test_asn_and_ja4_cannot_be_expressed(r: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        compile_rule(Rule.of(r), "fastly")


@pytest.mark.parametrize("workspace", ["short", "a" * 41, "has-hyphen-inside", "with space 123"])
def test_target_validation(workspace: str) -> None:
    assert validate_target("fastly", TARGET) == TARGET
    with pytest.raises(ConfigError):
        validate_target("fastly", {"workspace_id": workspace})


def test_the_workspace_of_the_target_is_filled_in() -> None:
    out = compile_rule(SAMPLE, "fastly", target=TARGET)
    assert json.loads(out.body)["scope"]["applies_to"] == [TARGET["workspace_id"]]
    assert "<WORKSPACE_ID>" not in out.body and "warn_fastly_workspace" not in codes(out)
