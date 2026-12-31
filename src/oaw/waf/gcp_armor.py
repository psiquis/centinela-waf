"""Google Cloud Armor: a custom rule of a backend security policy, as ``securityPolicies.addRule`` takes it.

Sources: https://docs.cloud.google.com/armor/docs/rules-language-reference,
https://docs.cloud.google.com/compute/docs/reference/rest/v1/securityPolicies/addRule and, for what each kind of
policy supports, https://docs.cloud.google.com/armor/docs/security-policy-overview (see ``docs/waf/gcp_armor.md``).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.model import FIELDS
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, bad_target, json_body

_ESCAPES = {"\\": "\\\\", "'": "\\'", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_NAME = r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?"
DESCRIPTION_LIMIT = 64
SUBEXPRESSIONS = 5


def _quoted(value: str) -> str:
    """A string literal of the expression language."""
    out = "".join(_ESCAPES.get(c) or (f"\\x{ord(c):02x}" if ord(c) < 32 or ord(c) == 127 else c) for c in value)
    return f"'{out}'"


_CONDITIONS: dict[str, Callable[[Any], str]] = {
    "ja4": lambda v: f"origin.tls_ja4_fingerprint == {_quoted(v)}",
    "asn": lambda v: f"origin.asn == {int(v)}",
    "ua": lambda v: f"request.headers['user-agent'].contains({_quoted(v)})",
    "method": lambda v: f"request.method == {_quoted(v)}",
    "path": lambda v: f"request.path.startsWith({_quoted(v)})",
}


def _rule_name(name: str) -> str:
    """A rule has no name: its description starts with this."""
    return f"OAW {name.removeprefix('oaw-')}"


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "preview"))
    parts = [_CONDITIONS[c](v) for c, v in r.items()]
    # reading an absent header is an error in this language: has() guards it, as the reference recommends, when the
    # limit of five subexpressions leaves room for it
    guarded = "ua" in r and len(parts) < SUBEXPRESSIONS
    if guarded:
        parts.insert(list(r).index("ua"), "has(request.headers['user-agent'])")
    expression = " && ".join(parts)
    rule: dict[str, Any] = {
        "priority": int(op.get("priority", 900)),
        "description": f"{_rule_name(name)}: {action}"[:DESCRIPTION_LIMIT],
        "match": {"expr": {"expression": expression}},
        "action": "deny(403)",
        "preview": action == "preview",
    }
    if action == "challenge":
        rule["action"] = "redirect"
        rule["redirectOptions"] = {"type": "GOOGLE_RECAPTCHA"}
    warnings = [msg("warn_gcp_priority"), msg("warn_gcp_console"), msg("warn_gcp_no_expiry")]
    if action == "preview":
        warnings.append(msg("warn_gcp_preview_logging"))
    elif action == "challenge":
        warnings.append(msg("warn_gcp_challenge"))
    else:
        warnings.append(msg("warn_gcp_block"))
    if "ja4" in r:
        # regional load balancers: "JA3 only" in the overview. Which conditions a service may use is decided without
        # its target, so the rule is not refused here: it goes out in preview with this said
        regional = op.get("target", {}).get("scope") == "regional"
        warnings.append(msg("warn_gcp_ja4_regional" if regional else "warn_gcp_ja4"))
    if "ua" in r:
        warnings.append(msg("warn_gcp_ua"))
        if not guarded:
            warnings.append(msg("warn_gcp_no_has"))
    if "path" in r:
        warnings.append(msg("warn_gcp_path"))
    texts = [str(r[c]) for c in ("ja4", "ua", "method", "path") if c in r]
    if any("'" in x or "\\" in x or not (x.isascii() and x.isprintable()) for x in texts):
        warnings.append(msg("warn_gcp_escaping"))
    warnings.append(msg("warn_gcp_unverified"))
    return CompiledRule("gcp_armor", json_body(rule), action, warnings, expression=expression)


def _check(target: Mapping[str, str]) -> None:
    if target.get("scope") == "global" and target.get("region"):
        raise bad_target(msg("target_gcp_region"))


def _complete(
    zone: str, fields: list[dict[str, str]], missing: list[str]
) -> tuple[list[dict[str, str]], list[str]]:  # fmt: skip
    """A regional policy is also found by its region."""
    values = {x["key"]: x["value"] for x in fields}
    if values.get("scope") == "regional" and not values.get("region"):
        return [*fields, {"key": "region", "value": ""}], [*missing, "region"]
    return fields, missing


SPEC = WAF(
    id="gcp_armor",
    name="Google Cloud Armor",
    compile_rule=_compile,
    conditions=FIELDS,
    actions=(
        Action("preview", "deploy_effect_preview"),
        Action("challenge", "deploy_effect_challenge", visible=True),
        Action("block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("project", "Project ID", r"[a-z][a-z0-9-]{4,28}[a-z0-9]"),
        TargetField("policy_name", "Security policy name", _NAME),
        TargetField("scope", "Scope", choices=("global", "regional")),
        TargetField("region", "Region", r"[a-z]+-[a-z]+[0-9]{1,2}", optional=True),
        TargetField("backend_service", "Backend service", _NAME, optional=True),
    ),
    options=("action", "priority"),
    rule_name=_rule_name,
    priority=(0, 2_147_483_646),  # 2147483647 is the default rule of the policy
    check_target=_check,
    complete_target=_complete,
)
