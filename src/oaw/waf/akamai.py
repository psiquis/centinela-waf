"""Akamai App & API Protector: a custom rule of a security configuration. See ``docs/waf/akamai.md``.

Schema and examples: https://techdocs.akamai.com/application-security/reference/post-config-custom-rules, which is
generated from https://github.com/akamai/akamai-apis/blob/main/apis/appsec/v1/openapi.json
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from oaw.messages import msg
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, json_body


def _date(t: datetime) -> str:
    """With milliseconds, as in every ``effectiveTimePeriod`` of Akamai's examples ("2021-08-05T01:00:00.000Z")."""
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    warnings = [msg("warn_akamai_activate")]
    cond: list[dict[str, Any]] = []
    for c, v in r.items():
        if c == "asn":
            cond.append({"type": "asNumberMatch", "positiveMatch": True, "value": [str(v)]})
        elif c == "method":
            cond.append({"type": "requestMethodMatch", "positiveMatch": True, "value": [v]})
        elif c == "ua":
            # "*" and "?" are wildcards here and no escape is documented: ``model.UA_TOKEN`` admits neither
            cond.append({
                "type": "requestHeaderMatch", "positiveMatch": True, "name": ["User-Agent"],
                "value": [f"*{v}*"], "valueWildcard": True, "valueCase": True})  # fmt: skip
            warnings.append(msg("warn_akamai_ua"))
    if "asn_lists" in op:
        warnings.append(msg("warn_akamai_asn_lists_ignored"))
    rule = {
        "name": name, "operation": "AND", "structured": True, "tag": ["oaw"], "conditions": cond,
        "effectiveTimePeriod": {"startDate": _date(op["start"]), "endDate": _date(end)},
    }  # fmt: skip
    return CompiledRule("akamai", json_body(rule), "alert", warnings)


SPEC = WAF(
    id="akamai",
    name="Akamai",
    compile_rule=_compile,
    # the documentation does not say how pathMatch treats segments, nor that the TLS fingerprint condition
    # takes JA4: both are left out
    conditions=("asn", "ua", "method"),
    actions=(Action("alert", "deploy_effect_logs"),),
    target=(
        TargetField("security_config", "Security configuration", r"[\w .()-]{1,100}"),
        TargetField("config_id", "Configuration ID", r"\d{1,12}"),
        TargetField("security_policy", "Security policy ID", r"[A-Za-z0-9_-]{1,50}"),
        TargetField("config_version", "Configuration version", r"\d{1,6}", optional=True),
        TargetField("contract", "Contract ID", r"[A-Za-z0-9-]{1,40}", optional=True),
        TargetField("account_switch_key", "Account switch key", r"[A-Za-z0-9:_-]{1,60}", optional=True),
    ),
    options=("asn_lists",),  # accepted so that older configurations still load; it is not used
    template="akamai",
    end_in_rule=True,
)
