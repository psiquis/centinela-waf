from __future__ import annotations

import json
from typing import Any

import pytest

from oaw.deploy import validate_target
from oaw.errors import ConfigError
from oaw.model import METHODS, Rule
from oaw.waf import CompiledRule, compile_rule, validate_options
from oaw.waf.azure_appgw import SPEC
from tests.waf import NOW

TARGET = {"subscription": "prod", "resource_group": "rg-edge", "policy": "edge-policy", "gateway": "agw-web"}
SAMPLE = Rule.of({"ua": "python-requests/", "method": "POST", "path": "/login"})
ALWAYS = {"warn_azure_appgw_priority", "warn_azure_appgw_policy"}
OWN = {
    "Log": set(),
    "JSChallenge": {"warn_azure_appgw_jschallenge", "warn_azure_appgw_prevention"},
    "Block": {"warn_azure_appgw_prevention"},
}


def codes(out: CompiledRule) -> set[str]:
    return {w.code for w in out.warnings}  # type: ignore[attr-defined]


def direct(r: dict[str, Any]) -> CompiledRule:
    return SPEC.compile_rule(r, "oaw-42", {"start": NOW}, NOW)


def condition(variable: dict[str, str], operator: str, value: str) -> dict[str, Any]:
    return {"matchVariables": [variable], "operator": operator, "negationConditon": False, "matchValues": [value]}


@pytest.mark.parametrize("action", list(OWN))
def test_exact_output_for_every_action(action: str) -> None:
    out = compile_rule(SAMPLE, "azure_appgw", name="oaw-42", options={"action": action})
    assert json.loads(out.body) == {
        "name": "Oaw42",
        "priority": 50,
        "ruleType": "MatchRule",
        "state": "Enabled",
        "action": action,
        "matchConditions": [
            condition({"variableName": "RequestHeaders", "selector": "User-Agent"}, "Contains", "python-requests/"),
            condition({"variableName": "RequestMethod"}, "Equal", "POST"),
            condition({"variableName": "RequestUri"}, "BeginsWith", "/login"),
        ],
    }
    path = {"warn_azure_appgw_path", "warn_azure_appgw_case"}
    assert out.action == action and codes(out) == ALWAYS | path | OWN[action]


def test_log_is_the_default() -> None:
    out = compile_rule(Rule.of({"method": "GET"}), "azure_appgw")
    assert out.action == "Log" and codes(out) == ALWAYS


@pytest.mark.parametrize(
    "value",
    ['a"b', "a\\b", '"], "action": "Allow', ".*+?()[]{}|^$", "two words", "cañón 漢", "x" * 300],
)
def test_hostile_text_is_one_literal_value(value: str) -> None:
    body = json.loads(direct({"ua": value, "path": value}).body)
    assert body["action"] == "Log" and [c["matchValues"] for c in body["matchConditions"]] == [[value], [value]]
    assert all("transforms" not in c for c in body["matchConditions"])


@pytest.mark.parametrize("method", sorted(METHODS))
def test_only_the_documented_methods(method: str) -> None:
    expressible = method not in ("TRACE", "CONNECT")
    assert SPEC.accepts("method", method) == expressible
    if expressible:
        assert compile_rule(Rule.of({"method": method}), "azure_appgw").body
    else:
        with pytest.raises(ConfigError):
            compile_rule(Rule.of({"method": method}), "azure_appgw")


@pytest.mark.parametrize("r", [{"asn": 64500}, {"ja4": "t13d1516h2_8daaf6152771_b186095e22b6"}])
def test_asn_and_ja4_cannot_be_expressed(r: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        compile_rule(Rule.of(r | {"path": "/x"}), "azure_appgw")


def test_priority_range() -> None:
    assert validate_options("azure_appgw", {"priority": 1}) and validate_options("azure_appgw", {"priority": 100})
    for bad in (0, 101):
        with pytest.raises(ConfigError):
            validate_options("azure_appgw", {"priority": bad})


@pytest.mark.parametrize(
    "target",
    [
        {"resource_group": "ends."}, {"policy": "has space"}, {"gateway": "-gw"}, {"subscription": "a/b"},
        {"policy": "p" * 129},
    ],
)  # fmt: skip
def test_target_validation(target: dict[str, str]) -> None:
    assert validate_target("azure_appgw", TARGET) == TARGET
    with pytest.raises(ConfigError):
        validate_target("azure_appgw", target)
