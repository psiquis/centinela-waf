"""Azure Front Door: a custom rule of a WAF policy."""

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


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    cond = []
    for c, v in r.items():
        variable, operator, selector = _CONDITIONS[c]
        cond.append({
            "matchVariable": variable, **({"selector": selector} if selector else {}),
            "operator": operator, "negateCondition": False, "matchValue": [str(v)]})  # fmt: skip
    rule = {
        # letters and digits only, starting with a letter
        "name": "".join(x for x in name if x.isalnum()).replace("oaw", "OAW", 1),
        "priority": int(op.get("priority", 100)), "enabledState": "Enabled",
        "ruleType": "MatchRule", "matchConditions": cond, "action": "Log",
    }  # fmt: skip
    warnings = []
    if "asn" in r:
        warnings.append(msg("warn_azure_asnmatch_api"))
    if "ja4" in r:
        warnings.append(msg("warn_azure_ja4"))
    return CompiledRule("azure_fd", json_body(rule), "Log", warnings)


SPEC = WAF(
    id="azure_fd",
    name="Azure Front Door",
    compile_rule=_compile,
    # it compares RequestUri, which is not the same as "the path starts with": the path is left out
    conditions=("ja4", "asn", "ua", "method"),
    actions=(Action("Log", "deploy_effect_logs"),),
    target=(
        TargetField("subscription", "Subscription", r"[\w .()-]{1,100}"),  # the same names repeat across subscriptions
        TargetField("resource_group", "Resource group", r"[\w.()-]{1,90}"),
        TargetField("policy", "WAF policy", r"[A-Za-z][A-Za-z0-9]{0,127}"),
    ),
    options=("priority",),
    template="azure_fd",
    priority=(1, 1_000_000),
)
