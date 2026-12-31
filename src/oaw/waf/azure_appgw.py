"""Azure Application Gateway WAF v2: a custom rule of a WAF policy.

Sources: https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/custom-waf-rules-overview and
https://learn.microsoft.com/en-us/azure/templates/microsoft.network/applicationgatewaywebapplicationfirewallpolicies
(see ``docs/waf/azure_appgw.md``).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, json_body

# match variable, selector, operator. ASN and TLS fingerprints do not exist in this product
_CONDITIONS: dict[str, tuple[str, str | None, str]] = {
    "ua": ("RequestHeaders", "User-Agent", "Contains"),
    "method": ("RequestMethod", None, "Equal"),
    "path": ("RequestUri", None, "BeginsWith"),
}
_METHODS = frozenset(("GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PATCH"))  # the documented values


def _accepts(condition: str, value: str | int) -> bool:
    return condition != "method" or value in _METHODS


def _rule_name(name: str) -> str:
    return "".join(x for x in name if x.isascii() and x.isalnum()).replace("oaw", "Oaw", 1)[:128]


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "Log"))
    cond = []
    for c, v in r.items():
        variable, selector, operator = _CONDITIONS[c]
        match_variable = {"variableName": variable, **({"selector": selector} if selector else {})}
        cond.append({
            "matchVariables": [match_variable], "operator": operator,
            "negationConditon": False, "matchValues": [str(v)]})  # fmt: skip  # (sic) as the schema spells it
    rule = {
        "name": _rule_name(name),
        "priority": int(op.get("priority", 50)), "ruleType": "MatchRule", "state": "Enabled", "action": action,
        "matchConditions": cond,
    }  # fmt: skip
    warnings = [msg("warn_azure_appgw_priority"), msg("warn_azure_appgw_policy")]
    if action == "JSChallenge":
        warnings.append(msg("warn_azure_appgw_jschallenge"))
    if action != "Log":
        warnings.append(msg("warn_azure_appgw_prevention"))
    if "path" in r:
        warnings.append(msg("warn_azure_appgw_path"))
    if "ua" in r or "path" in r:
        warnings.append(msg("warn_azure_appgw_case"))
    return CompiledRule("azure_appgw", json_body(rule), action, warnings)


SPEC = WAF(
    id="azure_appgw",
    name="Azure Application Gateway WAF v2",
    compile_rule=_compile,
    conditions=("ua", "method", "path"),
    actions=(
        Action("Log", "deploy_effect_logs"),
        Action("JSChallenge", "deploy_effect_challenge", visible=True),
        Action("Block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("subscription", "Subscription", r"[\w .()-]{1,100}"),
        TargetField("resource_group", "Resource group", r"[\w.()-]{0,89}[\w()-]"),
        TargetField("policy", "WAF policy", r"[\w.()-]{1,128}"),
        TargetField("gateway", "Application gateway", r"[A-Za-z0-9]([A-Za-z0-9_.-]{0,78}[A-Za-z0-9_])?", optional=True),
    ),
    options=("action", "priority"),
    priority=(1, 100),
    value_filter=_accepts,
    rule_name=_rule_name,
)
