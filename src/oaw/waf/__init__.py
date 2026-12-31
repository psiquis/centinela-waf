"""Translates the neutral rule into each WAF's dialect.

No function talks to the WAF: they return text for a person to review and apply. Each product has its own
module; to add one, write it and list it in ``_MODULES`` (see ``docs/adding-a-waf.md``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from oaw.errors import ConfigError
from oaw.messages import msg
from oaw.model import Rule
from oaw.waf import (
    akamai,
    aws,
    azure_appgw,
    azure_fd,
    cloudflare,
    f5_bigip,
    f5_xc,
    fastly,
    gcp_armor,
    imperva,
)
from oaw.waf.base import WAF, Action, CompiledRule, TargetField

__all__ = [
    "CONDITIONS",
    "REGISTRY",
    "WAF",
    "Action",
    "CompiledRule",
    "TargetField",
    "action_of",
    "blocks",
    "compile_rule",
    "is_visible",
    "validate_options",
]

# in the order in which they are offered
_MODULES = (
    cloudflare,
    aws,
    azure_fd,
    akamai,
    f5_xc,
    imperva,
    fastly,
    gcp_armor,
    azure_appgw,
    f5_bigip,
)
REGISTRY: dict[str, WAF] = {m.SPEC.id: m.SPEC for m in _MODULES}
CONDITIONS: dict[str, tuple[str, ...]] = {k: w.conditions for k, w in REGISTRY.items()}
_ASN_LIST = re.compile(r"[A-Za-z0-9_.-]{1,100}")


def _action(waf: str, options: Mapping[str, Any]) -> Action:
    w = REGISTRY[waf]
    return (w.action(str(options["action"])) if "action" in options else None) or w.actions[0]


def action_of(waf: str, options: Mapping[str, Any]) -> str:
    """The action the rule will go out with."""
    return _action(waf, options).name


def is_visible(waf: str, options: Mapping[str, Any]) -> bool:
    """Whether whoever visits the website notices that action."""
    return _action(waf, options).visible


def blocks(waf: str, options: Mapping[str, Any]) -> bool:
    return _action(waf, options).blocks


def validate_options(waf: str, options: Any) -> dict[str, Any]:
    """These become text that goes to a WAF: each value of its type and from a closed list or range."""

    def bad(text: str, public: str) -> ConfigError:
        return ConfigError(f"waf_options: {text}", public=public)

    if not isinstance(options, Mapping):
        raise bad("a table was expected", msg("waf_options_not_a_table"))
    w = REGISTRY[waf]
    if extra := set(options) - set(w.options):
        supports = ", ".join(w.options)
        text = f"unknown keys for {waf}: {', '.join(sorted(map(str, extra)))}. Allowed: {supports}"
        raise bad(text, msg("waf_option_not_valid"))
    out = dict(options)
    names = [a.name for a in w.actions]
    if "action" in out and out["action"] not in names:
        public = msg("waf_action_not_valid")
        raise bad(f"action: options for {waf}: {', '.join(names)}", public)
    if "priority" in out:
        minimum, maximum = w.priority
        if type(out["priority"]) is not int or not minimum <= out["priority"] <= maximum:
            public = msg("waf_priority_out_of_range", minimum=minimum, maximum=maximum)
            raise bad(f"priority: integer between {minimum} and {maximum}", public)
    if "ip_source" in out and out["ip_source"] not in ("RemoteAddr", "SocketAddr"):
        raise bad("ip_source: RemoteAddr or SocketAddr", msg("waf_option_not_valid"))
    if "asn_lists" in out:
        lists = out["asn_lists"]
        if not isinstance(lists, Mapping) or not all(
            isinstance(k, str) and k.isascii() and k.isdigit() and isinstance(v, str) and _ASN_LIST.fullmatch(v)
            for k, v in lists.items()
        ):
            public = msg("waf_asn_lists_not_valid")
            raise bad('asn_lists: { "64500" = "list_identifier" }', public)
    return out


def compile_rule(
    rule: Rule,
    waf: str,
    *,
    name: str = "oaw",
    hours: int = 24,
    options: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    end: datetime | None = None,
    target: Mapping[str, str] | None = None,
) -> CompiledRule:
    """Fails if the WAF does not express some condition. Trimming it would give a rule nobody has tested."""
    if waf not in REGISTRY:
        raise ConfigError(f"unknown WAF: {waf}. Options: {', '.join(REGISTRY)}")
    missing_ones = {c for c, v in rule.as_dict().items() if c not in CONDITIONS[waf] or not REGISTRY[waf].accepts(c, v)}
    if missing_ones:
        public = msg("waf_condition_not_expressible")
        raise ConfigError(f"{waf} cannot express exactly: {', '.join(sorted(missing_ones))}", public=public)
    start = now or datetime.now(UTC)
    end = end or start + timedelta(hours=hours)
    return REGISTRY[waf].compile_rule(
        rule.as_dict(), name, {**(options or {}), "start": start, "target": target or {}}, end
    )
