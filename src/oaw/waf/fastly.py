"""Fastly Next-Gen WAF: a request rule of a workspace, as the Fastly API takes it.

Sources: https://www.fastly.com/documentation/reference/api/ngwaf/rules/ and
https://www.fastly.com/documentation/guides/next-gen-waf/rules/defining-rule-conditions/ (see ``docs/waf/fastly.md``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, iso, json_body

_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "TRACE"))  # no OPTIONS, no CONNECT
_GLOB = re.compile(r"([\\*?\[\]{}])")


def _condition(field_name: str, operator: str, value: str) -> dict[str, str]:
    return {"type": "single", "field": field_name, "operator": operator, "value": value}


# asn and ja4 are absent: the Fastly API has no ASN field and only takes JA3 fingerprints
_CONDITIONS: dict[str, Callable[[str], dict[str, str]]] = {
    "ua": lambda v: _condition("user_agent", "contains", v),
    "method": lambda v: _condition("method", "equals", v),
    # "like" is a glob over the whole value: the path itself is escaped, the final * is the "starts with"
    "path": lambda v: _condition("path", "like", _GLOB.sub(r"\\\1", v) + "*"),
}


def _accepts(condition: str, value: str | int) -> bool:
    return condition != "method" or value in _METHODS


def _rule_name(name: str) -> str:
    """A rule has no name, only a description."""
    return f"OAW {name.removeprefix('oaw-')}"


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "add_signal"))
    signal = name[:25].lower()  # a signal name has 3 to 25 letters, digits, hyphens or spaces
    workspace = str(op.get("target", {}).get("workspace_id") or "")
    warnings = [] if workspace else [msg("warn_fastly_workspace")]
    step: dict[str, Any] = {"type": action}
    if action == "add_signal":
        step["signal"] = f"site.{signal}"
        warnings.append(msg("warn_fastly_signal", name=signal, signal=f"site.{signal}"))
    elif action == "browser_challenge":
        step["allow_interactive"] = False
        warnings.append(msg("warn_fastly_challenge"))
    else:
        warnings.append(msg("warn_fastly_block"))
    warnings += [msg("warn_fastly_expiry"), msg("warn_fastly_case")]
    if "ua" in r:
        warnings.append(msg("warn_fastly_ua_field"))
    if "path" in r:
        warnings.append(msg("warn_fastly_path"))
    rule = {
        "type": "request",
        "scope": {"type": "workspace", "applies_to": [workspace or "<WORKSPACE_ID>"]},
        "description": _rule_name(name),
        "enabled": True,  # the API creates them disabled unless told otherwise
        "group_operator": "all",
        "request_logging": "sampled",
        "expires_at": iso(end),
        "conditions": [_CONDITIONS[c](v) for c, v in r.items()],
        "actions": [step],
    }
    return CompiledRule("fastly", json_body(rule), action, warnings)


SPEC = WAF(
    id="fastly",
    name="Fastly Next-Gen WAF",
    compile_rule=_compile,
    conditions=("ua", "method", "path"),
    actions=(
        Action("add_signal", "deploy_effect_signal"),
        Action("browser_challenge", "deploy_effect_challenge", visible=True),
        Action("block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(TargetField("workspace_id", "Workspace ID", r"[A-Za-z0-9]{10,40}"),),
    options=("action",),
    end_in_rule=True,
    value_filter=_accepts,
    rule_name=_rule_name,
)
