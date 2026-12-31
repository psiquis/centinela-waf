"""Cloudflare WAF custom rules, in the Rules language. The API client is ``oaw.clients.cloudflare``."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oaw.clients.cloudflare import PHASE
from oaw.messages import msg
from oaw.model import FIELDS
from oaw.queries import DOMAIN
from oaw.waf.base import WAF, Action, CompiledRule, TargetField

_CONDITIONS = {
    "ja4": 'cf.bot_management.ja4 eq "{}"',
    "asn": "ip.src.asnum eq {}",
    "method": 'http.request.method eq "{}"',
    "ua": 'http.user_agent contains "{}"',
    "path": 'starts_with(http.request.uri.path, "{}")',
}
_WARNINGS = {
    "log": ("warn_cloudflare_log_needs_enterprise",),
    "managed_challenge": ("warn_cloudflare_challenge", "warn_cloudflare_challenge_breaks_api"),
    "block": ("warn_cloudflare_block",),
}


def _literal(v: Any) -> Any:
    """Inside a quoted string of the Rules language, ``\\`` and ``"`` are escaped with a backslash."""
    return v.replace("\\", "\\\\").replace('"', '\\"') if isinstance(v, str) else v


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "log"))
    warnings = [msg(code) for code in _WARNINGS[action]]
    if "ja4" in r:
        warnings.append(msg("warn_cloudflare_ja4_needs_bot_management"))
    warnings.append(msg("warn_cloudflare_rule_quota"))
    expression = "(" + " and ".join(_CONDITIONS[c].format(_literal(v)) for c, v in r.items()) + ")"
    return CompiledRule("cloudflare", expression, action, warnings)


def _complete(
    zone: str, fields: list[dict[str, str]], missing: list[str]
) -> tuple[list[dict[str, str]], list[str]]:  # fmt: skip
    fields = [*fields, {"key": "zone_id", "value": zone}, {"key": "phase", "value": PHASE}]
    if zone:  # the identifier is enough to find it
        return fields, [k for k in missing if k != "zone_name"]
    return fields, [*missing, "zone_id"]


SPEC = WAF(
    id="cloudflare",
    name="Cloudflare",
    compile_rule=_compile,
    conditions=FIELDS,
    actions=(
        Action("log", "deploy_effect_logs"),
        Action("managed_challenge", "deploy_effect_challenge", visible=True),
        Action("block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("zone_name", "Zone name", DOMAIN.pattern),
        TargetField("account", "Account", r"[\w .@'-]{1,100}", optional=True),
    ),
    options=("action",),
    template="cloudflare",
    by_hand="deploy_how_cloudflare",
    labels={"zone_id": "Zone ID", "phase": "Ruleset phase"},
    complete_target=_complete,
)
