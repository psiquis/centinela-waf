"""Translates the neutral rule into each WAF's dialect.

No function talks to the WAF: they return text for a person to review and apply.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from centinela.errors import ConfigError
from centinela.messages import msg
from centinela.model import FIELDS, Rule

VISIBLE_ACTIONS = frozenset(("managed_challenge", "block", "DENY"))  # those noticed by whoever visits the website
BLOCKING_ACTIONS = frozenset(("block", "DENY"))
_ASN_LIST = re.compile(r"[A-Za-z0-9_.-]{1,100}")


def action_of(waf: str, options: Mapping[str, Any]) -> str:
    """The action the rule will go out with."""
    w = REGISTRY[waf]
    return str(options.get("action", w.actions[0])) if w.actions else w.fixed_action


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
    if "action" in out and out["action"] not in w.actions:
        public = msg("waf_action_not_valid")
        raise bad(f"action: options for {waf}: {', '.join(w.actions)}", public)
    if "priority" in out:
        minimum, maximum = w.priority
        if type(out["priority"]) is not int or not minimum <= out["priority"] <= maximum:
            public = msg("waf_priority_out_of_range", minimum=minimum, maximum=maximum)
            raise bad(f"priority: integer between {minimum} and {maximum}", public)
    if "asn_lists" in out:
        lists = out["asn_lists"]
        if not isinstance(lists, Mapping) or not all(
            isinstance(k, str) and k.isascii() and k.isdigit() and isinstance(v, str) and _ASN_LIST.fullmatch(v)
            for k, v in lists.items()
        ):
            public = msg("waf_asn_lists_not_valid")
            raise bad('asn_lists: { "64500" = "list_identifier" }', public)
    return out


@dataclass
class CompiledRule:
    waf: str
    body: str
    action: str
    warnings: Sequence[str] = field(default_factory=list)


def _json(x: Any) -> str:
    return json.dumps(x, indent=2, ensure_ascii=False)


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cloudflare(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    fmt = {
        "ja4": 'cf.bot_management.ja4 eq "{}"',
        "asn": "ip.src.asnum eq {}",
        "method": 'http.request.method eq "{}"',
        "ua": 'http.user_agent contains "{}"',
        "path": 'starts_with(http.request.uri.path, "{}")',
    }
    action = action_of("cloudflare", op)
    warnings = [msg("warn_cloudflare_no_expiry", date=_iso(end))]
    if action == "log":
        warnings.append(msg("warn_cloudflare_log_needs_enterprise"))
    elif action == "managed_challenge":
        warnings.append(msg("warn_cloudflare_challenge"))
    else:
        warnings.append(msg("warn_cloudflare_block"))
    if "ja4" in r:
        warnings.append(msg("warn_cloudflare_ja4_needs_bot_management"))
    return CompiledRule(
        "cloudflare", "(" + " and ".join(fmt[c].format(v) for c, v in r.items()) + ")", action, warnings
    )


def _aws(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    def compare(field_name: dict[str, Any], position: str, value: str) -> dict[str, Any]:
        return {"ByteMatchStatement": {
            "FieldToMatch": field_name, "PositionalConstraint": position, "SearchString": value,
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}  # fmt: skip

    do_it: dict[str, Callable[[Any], dict[str, Any]]] = {
        "ja4": lambda v: compare({"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}, "EXACTLY", v),
        "asn": lambda v: {"AsnMatchStatement": {"AsnList": [v]}},
        "method": lambda v: compare({"Method": {}}, "EXACTLY", v),
        "ua": lambda v: compare({"SingleHeader": {"Name": "user-agent"}}, "CONTAINS", v),
        "path": lambda v: compare({"UriPath": {}}, "STARTS_WITH", v),
    }
    parts = [do_it[c](v) for c, v in r.items()]
    rule = {
        "Name": name,
        "Priority": int(op.get("priority", 0)),
        "Statement": parts[0] if len(parts) == 1 else {"AndStatement": {"Statements": parts}},
        "Action": {"Count": {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name},
    }  # fmt: skip
    warnings = [msg("warn_aws_no_expiry", date=_iso(end)), msg("warn_aws_priority")]
    return CompiledRule("aws", _json(rule), "Count", warnings)


def _azure(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    do_it: dict[str, tuple[str, str, str | None]] = {
        "ja4": ("JA4", "ClientFingerprint", None),
        "asn": ("RemoteAddr", "AsnMatch", None),
        "method": ("RequestMethod", "Equal", None),
        "ua": ("RequestHeader", "Contains", "User-Agent"),
    }
    cond = []
    for c, v in r.items():
        variable, operator, selector = do_it[c]
        cond.append({
            "matchVariable": variable, **({"selector": selector} if selector else {}),
            "operator": operator, "negateCondition": False, "matchValue": [str(v)]})  # fmt: skip
    rule = {
        "name": "".join(x for x in name.title() if x.isalnum()),
        "priority": int(op.get("priority", 100)), "enabledState": "Enabled",
        "ruleType": "MatchRule", "matchConditions": cond, "action": "Log",
    }  # fmt: skip
    warnings = [msg("warn_azure_no_expiry", date=_iso(end))]
    if "asn" in r:
        warnings.append(msg("warn_azure_asnmatch_api"))
    if "ja4" in r:
        warnings.append(msg("warn_azure_ja4"))
    return CompiledRule("azure_fd", _json(rule), "Log", warnings)


def _akamai(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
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
        "name": name, "operation": "AND", "tag": ["centinela"], "conditions": cond,
        "effectiveTimePeriod": {"startDate": _iso(op["start"]), "endDate": _iso(end)},
    }  # fmt: skip
    return CompiledRule("akamai", _json(rule), "alert", warnings)


def _f5(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = action_of("f5_xc", op)
    spec: dict[str, Any] = {"action": action, "expiration_timestamp": _iso(end)}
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
    if action == "DENY":
        warnings = [
            msg("warn_f5_deny"),
            msg("warn_f5_deny_test_first"),
        ]
    else:
        warnings = [
            msg("warn_f5_next_policy"),
            msg("warn_f5_skips_rest"),
            msg("warn_f5_to_block"),
        ]
    return CompiledRule("f5_xc", _json({"metadata": {"name": name}, "spec": spec}), action, warnings)


@dataclass(frozen=True)
class WAF:
    """Everything that changes from one WAF to another, except creating rules in it (see ``appliers``)."""

    name: str
    compile_rule: Callable[[Mapping[str, Any], str, Mapping[str, Any], datetime], CompiledRule]
    conditions: tuple[str, ...]  # those it expresses with the same meaning with which they were tested
    options: tuple[str, ...]
    where: str  # where the rule is placed
    template: str  # log format suggested by default
    actions: tuple[str, ...] = ()  # those that can be requested; the first, with the lowest impact, is the default
    fixed_action: str = ""
    priority: tuple[int, int] = (0, 0)


# Azure compares RequestUri, which is not the same as "the path starts with", and Akamai's
# documentation does not clarify how pathMatch treats segments. In both, the path is left out.
_NO_PATH = ("ja4", "asn", "ua", "method")
REGISTRY: dict[str, WAF] = {
    "cloudflare": WAF(
        "Cloudflare", _cloudflare, FIELDS, ("action",), msg("waf_where_cloudflare"), "cloudflare", ("log", "managed_challenge", "block"),
    ),
    "aws": WAF(
        "AWS WAF", _aws, FIELDS, ("priority",), msg("waf_where_aws"), "cloudfront",
        fixed_action="Count", priority=(0, 10_000_000),
    ),
    "azure_fd": WAF(
        "Azure Front Door", _azure, _NO_PATH, ("priority",),
        msg("waf_where_azure_fd"), "azure_fd", fixed_action="Log",
        priority=(1, 1_000_000),
    ),
    "akamai": WAF(
        "Akamai", _akamai, _NO_PATH, ("asn_lists",),
        msg("waf_where_akamai"), "akamai", fixed_action="alert",
    ),
    "f5_xc": WAF(
        "F5 Distributed Cloud", _f5, FIELDS, ("action",), msg("waf_where_f5_xc"), "f5_xc",
        ("NEXT_POLICY", "DENY"),
    ),
}  # fmt: skip
CONDITIONS: dict[str, tuple[str, ...]] = {k: w.conditions for k, w in REGISTRY.items()}


def compile_rule(
    rule: Rule,
    waf: str,
    *,
    name: str = "centinela",
    hours: int = 24,
    options: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    end: datetime | None = None,
) -> CompiledRule:
    """Fails if the WAF does not express some condition. Trimming it would give a rule nobody has tested."""
    if waf not in REGISTRY:
        raise ConfigError(f"unknown WAF: {waf}. Options: {', '.join(REGISTRY)}")
    missing_ones = set(rule.as_dict()) - set(CONDITIONS[waf])
    if missing_ones:
        public = msg("waf_condition_not_expressible")
        raise ConfigError(f"{waf} cannot express exactly: {', '.join(sorted(missing_ones))}", public=public)
    start = now or datetime.now(UTC)
    end = end or start + timedelta(hours=hours)
    return REGISTRY[waf].compile_rule(rule.as_dict(), name, {**(options or {}), "start": start}, end)
