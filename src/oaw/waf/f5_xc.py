"""F5 Distributed Cloud: a rule of a service policy."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.model import FIELDS
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, iso, json_body

_NAME = r"[a-z0-9][a-z0-9-]{0,62}"
_WARNINGS = {
    "NEXT_POLICY": ("warn_f5_next_policy", "warn_f5_skips_rest", "warn_f5_to_block"),
    "DENY": ("warn_f5_deny", "warn_f5_deny_test_first"),
}


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "NEXT_POLICY"))
    spec: dict[str, Any] = {"action": action, "expiration_timestamp": iso(end)}
    for c, v in r.items():
        if c == "ja4":
            spec["ja4_tls_fingerprint"] = {"exact_values": [v]}
        elif c == "asn":
            spec["asn_list"] = {"as_numbers": [v]}
        elif c == "method":
            spec["http_method"] = {"methods": [v]}
        elif c == "ua":
            pattern = str(v).replace(".", r"\.")
            spec["headers"] = [{"name": "User-Agent", "item": {"regex_values": [f".*{pattern}.*"]}}]
        elif c == "path":
            spec["path"] = {"prefix_values": [v]}
    body = json_body({"metadata": {"name": name}, "spec": spec})
    return CompiledRule("f5_xc", body, action, [msg(code) for code in _WARNINGS[action]])


SPEC = WAF(
    id="f5_xc",
    name="F5 Distributed Cloud",
    compile_rule=_compile,
    conditions=FIELDS,
    actions=(
        Action("NEXT_POLICY", "deploy_effect_next_policy"),
        Action("DENY", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("tenant", "F5 tenant", _NAME),
        TargetField("namespace", "Namespace", _NAME),
        TargetField("load_balancer", "HTTP load balancer", _NAME),
    ),
    options=("action",),
    template="f5_xc",
    end_in_rule=True,
)
