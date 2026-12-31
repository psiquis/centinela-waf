"""Akamai App & API Protector: a custom rule of a security configuration."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, iso, json_body


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    warnings = [msg("warn_akamai_activate")]
    cond: list[dict[str, Any]] = []
    for c, v in r.items():
        if c == "ja4":
            cond.append({"type": "clientTlsFingerprintMatch", "positiveMatch": True, "value": [v]})
        elif c == "asn":
            entries = op.get("asn_lists", {}).get(str(v))
            if not entries:
                entries = f"REPLACE_WITH_ASN_LIST_{v}"
                warnings.append(msg("warn_akamai_asn_list", asn=v))
            cond.append({"type": "clientListMatch", "positiveMatch": True, "value": [entries]})
        elif c == "method":
            cond.append({"type": "requestMethodMatch", "positiveMatch": True, "value": [v]})
        elif c == "ua":
            cond.append({
                "type": "requestHeaderMatch", "positiveMatch": True, "name": ["User-Agent"],
                "value": [f"*{v}*"], "valueWildcard": True, "valueCase": True})  # fmt: skip
    rule = {
        "name": name, "operation": "AND", "tag": ["oaw"], "conditions": cond,
        "effectiveTimePeriod": {"startDate": iso(op["start"]), "endDate": iso(end)},
    }  # fmt: skip
    return CompiledRule("akamai", json_body(rule), "alert", warnings)


SPEC = WAF(
    id="akamai",
    name="Akamai",
    compile_rule=_compile,
    # the documentation does not clarify how pathMatch treats segments: the path is left out
    conditions=("ja4", "asn", "ua", "method"),
    actions=(Action("alert", "deploy_effect_logs"),),
    target=(
        TargetField("security_config", "Security configuration", r"[\w .()-]{1,100}"),
        TargetField("security_policy", "Security policy ID", r"[A-Za-z0-9_-]{1,50}"),
        TargetField("contract", "Contract ID", r"[A-Za-z0-9-]{1,40}", optional=True),
        TargetField("account_switch_key", "Account switch key", r"[A-Za-z0-9:_-]{1,60}", optional=True),
        TargetField("config_version", "Configuration version", r"\d{1,6}", optional=True),
    ),
    options=("asn_lists",),
    template="akamai",
    end_in_rule=True,
    one_of={"contract_or_account": ("contract", "account_switch_key")},
    labels={"contract_or_account": "Contract ID or account switch key"},
)
