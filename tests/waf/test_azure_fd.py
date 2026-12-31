from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

import pytest
from azure.mgmt.frontdoor import models as az

from oaw.errors import ConfigError
from oaw.messages import CATALOG
from oaw.model import Rule
from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule, validate_options
from oaw.waf.azure_fd import SPEC
from tests.waf import NOW, rule

TARGET = {"subscription": "prod", "resource_group": "rg-edge", "policy": "EdgePolicy"}

# https://learn.microsoft.com/en-us/azure/templates/microsoft.network/frontdoorwebapplicationfirewallpolicies


def _condition(variable: str, operator: str, value: str, **extra: str) -> dict[str, Any]:
    return {"matchVariable": variable, **extra, "operator": operator, "negateCondition": False, "matchValue": [value]}


def test_the_exact_rule() -> None:
    out = compile_rule(rule("azure_fd"), "azure_fd", name="oaw-0a1b2c3d")
    assert json.loads(out.body) == {
        "name": "OAW0a1b2c3d",
        "priority": 100,
        "enabledState": "Enabled",
        "ruleType": "MatchRule",
        "matchConditions": [
            _condition("JA4", "ClientFingerprint", GO),
            _condition("RemoteAddr", "AsnMatch", str(CENTER[0])),
            _condition("RequestHeader", "Contains", "Chrome/", selector="User-Agent"),
            _condition("RequestMethod", "Equal", "GET"),
        ],
        "action": "Log",
    }
    assert [w.code for w in out.warnings] == [
        "warn_azure_order", "warn_azure_asnmatch_api", "warn_azure_remoteaddr", "warn_azure_ja4",
        "warn_azure_case", "warn_azure_cli", "warn_azure_whole_policy",
    ]  # fmt: skip


def test_the_names_the_sdk_knows() -> None:
    # JA4, ClientFingerprint and AsnMatch may be newer than the installed SDK: the older ones are checked
    r = json.loads(compile_rule(rule("azure_fd"), "azure_fd").body)
    assert re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", r["name"]) and r["action"] == az.ActionType.LOG.value
    variables = {v.value for v in az.MatchVariable}
    assert {"RemoteAddr", "SocketAddr", "RequestHeader", "RequestMethod"} <= variables


@pytest.mark.parametrize(
    ("action", "code"), [("CAPTCHA", "captcha"), ("JSChallenge", "jschallenge"), ("Block", "block")]
)
def test_visible_actions(action: str, code: str) -> None:
    out = compile_rule(rule("azure_fd"), "azure_fd", options={"action": action})
    assert out.action == json.loads(out.body)["action"] == action
    codes = [w.code for w in out.warnings]
    assert codes[:2] == [f"warn_azure_{code}", "warn_azure_prevention"]


def test_the_warnings_say_what_microsoft_documents_today() -> None:
    # CAPTCHA "Applies to: Front Door Premium", first request over 64 KB blocked:
    # https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/captcha-challenge
    captcha = CATALOG["warn_azure_captcha"]
    assert "Premium" in captcha and "64 KB" in captcha and "not confirmed" not in captcha
    # neither the ASN nor the fingerprint page names a minimum API version, or an enablement by Microsoft
    for code in ("warn_azure_asnmatch_api", "warn_azure_ja4"):
        assert "Premium" in CATALOG[code] and "or later" not in CATALOG[code]
    assert "needed Microsoft" not in CATALOG["warn_azure_ja4"]


def test_the_socket_address() -> None:
    out = compile_rule(rule("azure_fd"), "azure_fd", options={"ip_source": "SocketAddr"})
    assert json.loads(out.body)["matchConditions"][1]["matchVariable"] == "SocketAddr"
    assert "warn_azure_socketaddr" in [w.code for w in out.warnings]
    with pytest.raises(ConfigError):
        validate_options("azure_fd", {"ip_source": "RequestUri"})


def test_the_name_has_only_letters_and_digits() -> None:
    assert json.loads(compile_rule(rule("azure_fd"), "azure_fd", name="oaw-0a1b2c3d").body)["name"] == "OAW0a1b2c3d"


def test_hostile_text_stays_a_literal() -> None:
    hostile = 'a"b\\c d.*(x)$ \u00f1'
    r = json.loads(SPEC.compile_rule({"ua": hostile}, "oaw-\u00f1", {"start": NOW}, datetime.max).body)
    assert r["matchConditions"] == [_condition("RequestHeader", "Contains", hostile, selector="User-Agent")]
    assert r["name"] == "OAW"


def test_a_resource_group_cannot_end_in_a_period() -> None:
    pattern = next(f.pattern for f in SPEC.target if f.key == "resource_group")
    assert re.fullmatch(pattern, "rg.edge_(1)") and not re.fullmatch(pattern, "rg.")


def test_trace_is_not_a_front_door_method() -> None:
    # https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-custom-rules
    assert SPEC.accepts("method", "CONNECT") and not SPEC.accepts("method", "TRACE")
    with pytest.raises(ConfigError):
        compile_rule(Rule.of({"method": "TRACE"}), "azure_fd")
