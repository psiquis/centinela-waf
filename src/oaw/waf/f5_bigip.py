"""F5 BIG-IP: an iRule attached to the virtual server.

The rule is an iRule and not an Advanced WAF policy object: no object for an arbitrary AND of conditions was
found in the security policy. Sources: https://clouddocs.f5.com/api/irules/ (see ``docs/waf/f5_bigip.md``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, iso

_PLAIN = re.compile(r"[A-Za-z0-9._~/ -]*")
_SPECIAL = frozenset('\\"$[]{}')


def _tcl(value: str) -> str:
    """One literal Tcl word. Braces when nothing in the value means anything; otherwise quotes, with every
    character that is substituted, or that counts for the braces around the code, escaped."""
    if _PLAIN.fullmatch(value):
        return f"{{{value}}}"
    out = "".join(
        "\\" + c if c in _SPECIAL else f"\\u{ord(c):04x}" if ord(c) < 32 or ord(c) == 127 else c for c in value
    )
    return f'"{out}"'


# asn and ja4 are absent: no iRule command or field gives either of them
_CONDITIONS: dict[str, Callable[[str], str]] = {
    "ua": lambda v: f'[HTTP::header value "User-Agent"] contains {_tcl(v)}',
    "method": lambda v: f"[HTTP::method] equals {_tcl(v)}",
    "path": lambda v: f"[HTTP::path] starts_with {_tcl(v)}",
}
_ORDER = ("method", "path", "ua")  # the cheapest comparisons first


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "log"))
    rule_name = re.sub(r"[^A-Za-z0-9-]", "", name)  # it goes into a comment and a log line
    tests = [f"[clock seconds] < {int(end.timestamp())}", *(_CONDITIONS[c](r[c]) for c in _ORDER if c in r)]
    what = "blocked" if action == "block" else "match"
    body = [f'log local0. "{rule_name} {what} client=[IP::client_addr] host=[HTTP::host]"']
    if action == "block":
        body.append("HTTP::respond 403 content {Forbidden}")
    lines = [
        "when HTTP_REQUEST {",
        f"    # OAW {rule_name.removeprefix('oaw-')} - inactive after {iso(end)}",
        "    if { " + "\n         && ".join(tests) + " } {",
        *(f"        {x}" for x in body),
        "    }",
        "}",
    ]
    warnings = [msg("warn_f5_bigip_untested"), msg("warn_f5_bigip_attach"), msg("warn_f5_bigip_expiry")]
    warnings.append(msg("warn_f5_bigip_block" if action == "block" else "warn_f5_bigip_log"))
    if "ua" in r:
        warnings.append(msg("warn_f5_bigip_ua"))
    if "method" in r:
        warnings.append(msg("warn_f5_bigip_method"))
    if "path" in r:
        warnings.append(msg("warn_f5_bigip_path"))
    if not all(str(v).isascii() for v in r.values()):
        warnings.append(msg("warn_f5_bigip_non_ascii"))
    return CompiledRule("f5_bigip", "\n".join(lines), action, warnings)


SPEC = WAF(
    id="f5_bigip",
    name="F5 BIG-IP (iRule)",
    compile_rule=_compile,
    conditions=("ua", "method", "path"),
    actions=(
        Action("log", "deploy_effect_logs"),
        Action("block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("device", "Device or cluster", r"[\w.-]{1,100}", optional=True),
        TargetField("partition", "Partition", r"[A-Za-z][\w.-]{0,63}"),
        TargetField("virtual_server", "Virtual server", r"[A-Za-z][\w./-]{0,254}"),
    ),
    options=("action",),
    end_in_rule=True,
)
