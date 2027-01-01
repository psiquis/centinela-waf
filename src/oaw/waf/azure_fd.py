"""Azure Front Door: a custom rule of a WAF policy. See ``docs/waf/azure_fd.md``."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, json_body

# match variable, operator, selector
_CONDITIONS: dict[str, tuple[str, str, str | None]] = {
    "ja4": ("JA4", "ClientFingerprint", None),
    "asn": ("RemoteAddr", "AsnMatch", None),
    "method": ("RequestMethod", "Equal", None),
    "ua": ("RequestHeader", "Contains", "User-Agent"),
}
# https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-custom-rules (no TRACE)
_METHODS = frozenset((
    "GET", "POST", "PUT", "HEAD", "DELETE", "LOCK", "UNLOCK", "PROFILE", "OPTIONS", "PROPFIND", "PROPPATCH", "MKCOL",
    "COPY", "MOVE", "PATCH", "CONNECT",
))  # fmt: skip
_WARNINGS = {
    "Log": (),
    "CAPTCHA": ("warn_azure_captcha", "warn_azure_prevention"),
    "JSChallenge": ("warn_azure_jschallenge", "warn_azure_prevention"),
    "Block": ("warn_azure_block", "warn_azure_prevention"),
}


def _accepts(condition: str, value: str | int) -> bool:
    return condition != "method" or value in _METHODS


def _rule_name(name: str) -> str:
    """Letters and digits only, starting with a letter."""
    return "".join(x for x in name if x.isascii() and x.isalnum()).replace("oaw", "OAW", 1)


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "Log"))
    ip_source = str(op.get("ip_source", "RemoteAddr"))
    priority = int(op.get("priority", 100))
    cond = []
    for c, v in r.items():
        variable, operator, selector = _CONDITIONS[c]
        cond.append({
            "matchVariable": ip_source if c == "asn" else variable, **({"selector": selector} if selector else {}),
            "operator": operator, "negateCondition": False, "matchValue": [str(v)]})  # fmt: skip
    rule = {
        "name": _rule_name(name),
        "priority": priority, "enabledState": "Enabled",
        "ruleType": "MatchRule", "matchConditions": cond, "action": action,
    }  # fmt: skip
    warnings = [msg(code) for code in _WARNINGS[action]]
    warnings.append(msg("warn_azure_order", priority=priority))
    if "asn" in r:
        warnings.append(msg("warn_azure_asnmatch_api"))
        warnings.append(msg("warn_azure_remoteaddr" if ip_source == "RemoteAddr" else "warn_azure_socketaddr"))
    if "ja4" in r:
        warnings.append(msg("warn_azure_ja4"))
    if "ua" in r:
        warnings.append(msg("warn_azure_case"))
    if "asn" in r or "ja4" in r or action in ("CAPTCHA", "JSChallenge"):
        warnings.append(msg("warn_azure_cli"))
    warnings.append(msg("warn_azure_whole_policy"))
    return CompiledRule("azure_fd", json_body(rule), action, warnings)


SPEC = WAF(
    id="azure_fd",
    name="Azure Front Door",
    compile_rule=_compile,
    # no Microsoft page says whether RequestUri is the full URL or the path: neither BeginsWith nor a RegEx can be
    # claimed to mean what was tested, and the path is left out (docs/verify-a-waf.md asks for the test that settles it)
    conditions=("ja4", "asn", "ua", "method"),
    actions=(
        Action("Log", "deploy_effect_logs"),
        Action("CAPTCHA", "deploy_effect_challenge", visible=True),
        Action("JSChallenge", "deploy_effect_challenge", visible=True),
        Action("Block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("subscription", "Subscription", r"[\w .()-]{1,100}"),  # the same names repeat across subscriptions
        TargetField("resource_group", "Resource group", r"[\w.()-]{0,89}[\w()-]"),  # Azure forbids a final period
        TargetField("policy", "WAF policy", r"[A-Za-z][A-Za-z0-9]{0,127}"),
    ),
    options=("action", "priority", "ip_source"),
    template="azure_fd",
    value_filter=_accepts,
    rule_name=_rule_name,
    priority=(1, 1_000_000),  # bounds of OAW: Microsoft documents none
)
