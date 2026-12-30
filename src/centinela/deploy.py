"""Where exactly a rule has to be deployed, by whom, with what effect and until when.

Each service may carry a structured deployment target for its WAF (``target``). Nothing is invented: what is
not filled in is reported as missing. The console paths are guidance written for people; they have not been
checked against every version of each product.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from centinela.cloudflare import PHASE
from centinela.errors import ConfigError
from centinela.messages import item, join, msg
from centinela.queries import DOMAIN
from centinela.store import APPROVED, EXPIRED, HANDLED_ELSEWHERE, LEGITIMATE, PENDING, REJECTED


@dataclass(frozen=True)
class TargetField:
    key: str
    label: str  # English, for the console and the notifications
    pattern: str = ""
    choices: tuple[str, ...] = ()
    optional: bool = False  # never reported as missing


_LABEL_DNS = r"[a-z0-9][a-z0-9-]{0,62}"
_AZURE_NAME = r"[\w .()-]{1,100}"

TARGETS: dict[str, tuple[TargetField, ...]] = {
    "cloudflare": (TargetField("zone_name", "Zone name", DOMAIN.pattern),),
    "aws": (
        TargetField("web_acl", "Web ACL", r"[A-Za-z0-9_-]{1,128}"),
        TargetField("scope", "Scope", choices=("REGIONAL", "CLOUDFRONT")),
        TargetField("region", "Region", r"[a-z]{2}(-[a-z]+)+-\d"),
        TargetField(
            "arn", "Web ACL ARN",
            r"arn:aws[a-z-]*:wafv2:[a-z0-9-]+:\d{12}:(regional|global)/webacl/[A-Za-z0-9_-]{1,128}/[A-Za-z0-9-]{1,64}",
            optional=True,
        ),
    ),
    "azure_fd": (
        TargetField("subscription", "Subscription", _AZURE_NAME),
        TargetField("resource_group", "Resource group", r"[\w.()-]{1,90}"),
        TargetField("policy", "WAF policy", r"[A-Za-z][A-Za-z0-9]{0,127}"),
    ),
    "akamai": (
        TargetField("security_config", "Security configuration", r"[\w .()-]{1,100}"),
        TargetField("security_policy", "Security policy ID", r"[A-Za-z0-9_-]{1,50}"),
    ),
    "f5_xc": (
        TargetField("tenant", "F5 tenant", _LABEL_DNS),
        TargetField("namespace", "Namespace", _LABEL_DNS),
        TargetField("load_balancer", "HTTP load balancer", _LABEL_DNS),
    ),
}  # fmt: skip

_EFFECTS = {
    "log": "deploy_effect_logs", "Count": "deploy_effect_logs", "Log": "deploy_effect_logs",
    "alert": "deploy_effect_logs", "NEXT_POLICY": "deploy_effect_next_policy",
    "managed_challenge": "deploy_effect_challenge", "block": "deploy_effect_block", "DENY": "deploy_effect_block",
}  # fmt: skip
_CLOSED = (REJECTED, LEGITIMATE, HANDLED_ELSEWHERE, EXPIRED)
_END_IN_RULE = ("akamai", "f5_xc")  # their compiled rule carries an end date


def validate_target(waf: str, target: Any) -> dict[str, str]:
    """The fields of the target that are filled in, each checked. Raises ``ConfigError`` on the first bad one."""

    def bad(public: str) -> ConfigError:
        return ConfigError(f"target: {public}", public=public)

    if target is None:
        return {}
    if not isinstance(target, Mapping):
        raise bad(msg("target_not_a_table"))
    fields = {f.key: f for f in TARGETS.get(waf, ())}
    if set(target) - set(fields):
        raise bad(msg("target_unknown_field"))
    out: dict[str, str] = {}
    for key, value in target.items():
        f = fields[key]
        if not isinstance(value, str) or len(value) > 300:
            raise bad(msg("target_field_not_valid", field=key))
        value = value.strip()
        if not value:
            continue
        ok = value in f.choices if f.choices else bool(re.fullmatch(f.pattern, value))
        if not ok:
            raise bad(msg("target_field_not_valid", field=key))
        out[key] = value
    if waf == "aws":
        region, scope, arn = out.get("region"), out.get("scope"), out.get("arn")
        if scope == "CLOUDFRONT" and region and region != "us-east-1":
            raise bad(msg("target_cloudfront_region"))
        if arn:
            part = arn.split(":")
            kind = part[5].partition("/")[0]
            if (region and part[3] != region) or (scope and (kind == "global") != (scope == "CLOUDFRONT")):
                raise bad(msg("target_arn_mismatch"))
    return out


def _fields(waf: str, zone: str, target: Mapping[str, str]) -> tuple[list[dict[str, str]], list[str]]:
    """The fields to show, filled in or not, and which of the needed ones are missing."""
    out = [{"key": f.key, "value": target.get(f.key, "")} for f in TARGETS.get(waf, ())]
    missing = [f.key for f in TARGETS.get(waf, ()) if not f.optional and not target.get(f.key)]
    if waf == "cloudflare":
        out += [{"key": "zone_id", "value": zone}, {"key": "phase", "value": PHASE}]
        missing += [] if zone else ["zone_id"]
    if waf == "azure_fd":  # one of the two is enough to find the policy
        missing = [k for k in missing if k not in ("subscription", "resource_group")]
        if not (target.get("subscription") or target.get("resource_group")):
            missing.insert(0, "subscription_or_group")
    if waf == "aws":
        out = [x for x in out if x["key"] != "arn" or x["value"]]
    return out, missing


def _iso(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def removal(
    *, waf: str, status: str, has_rule: bool, direct: bool, applied: Mapping[str, Any] | None, expires: int | None,
    hours: int,
) -> str:  # fmt: skip
    """Who removes the rule and when. One story, the same in every place where it is told."""
    where = applied or {}
    if where and not where.get("pending"):
        if status in _CLOSED:
            return msg("deploy_remove_now_manual" if where.get("manual") else "deploy_remove_now_centinela")
        if not where.get("manual"):
            return msg("deploy_remove_centinela", date=_iso(expires or 0))
    elif where:
        return msg("deploy_remove_centinela", date=_iso(expires or 0))
    if status in _CLOSED:
        return msg("deploy_remove_closed")
    if not has_rule:
        return msg("deploy_remove_no_rule")
    if status == APPROVED and expires:
        text = msg("deploy_remove_either" if direct and not where else "deploy_remove_by_hand", date=_iso(expires))
    else:
        text = msg("deploy_remove_either_pending" if direct else "deploy_remove_after_approval", hours=hours)
    return join(text, msg("deploy_end_date_in_rule")) if waf in _END_IN_RULE else text


def deploy_block(
    *, client: str, domain: str, waf: str, waf_name: str, zone: str, target: Mapping[str, str], action: str,
    direct: bool, proposal: Mapping[str, Any], hours: int,
) -> dict[str, Any]:  # fmt: skip
    """The "Deploy to" block of one proposal, as data and codes."""
    fields, missing = _fields(waf, zone, target)
    how = "deploy_how_centinela" if direct else "deploy_how_cloudflare" if waf == "cloudflare" else "deploy_how_manual"
    status = str(proposal.get("status", PENDING))
    has_rule = proposal.get("rule") is not None
    if waf and not has_rule and not proposal.get("applied"):
        how = "deploy_how_no_rule"
    remove = removal(
        waf=waf, status=status, has_rule=has_rule, direct=direct, applied=proposal.get("applied"),
        expires=proposal.get("expires"), hours=hours,
    )  # fmt: skip
    return {
        "client": client, "domain": domain, "waf": waf, "waf_name": waf_name, "direct": direct,
        "fields": fields, "missing": missing,
        "path": item(msg(f"deploy_path_{waf}" if waf in TARGETS else "deploy_path_unknown")),
        "how": item(msg(how if waf else "deploy_how_unknown")),
        "action": action,
        "effect": item(msg(_EFFECTS[action]) if action in _EFFECTS else msg("deploy_effect_unknown")),
        "removal": item(remove),
    }  # fmt: skip


def labels(waf: str) -> dict[str, str]:
    """English name of each field of the block."""
    out = {f.key: f.label for f in TARGETS.get(waf, ())}
    out |= {"zone_id": "Zone ID", "phase": "Ruleset phase", "subscription_or_group": "Subscription or resource group"}
    return out


def filled(block: Mapping[str, Any]) -> str:
    """The target in one line, for a spreadsheet."""
    return "; ".join(f"{x['key']}={x['value']}" for x in block["fields"] if x["value"])


def lines(block: Mapping[str, Any]) -> list[str]:
    """The block as plain English text, for the command line and the notifications."""
    names = labels(block["waf"])
    out = ["Deploy to:"]
    head = [("Client", block["client"]), ("Domain", block["domain"]), ("WAF", block["waf_name"])]
    head += [(names.get(x["key"], x["key"]), x["value"]) for x in block["fields"]]
    out += [f"  {k}: {v}" for k, v in head if v]
    if block["missing"]:
        out.append(f"  Not filled in for this service: {', '.join(names.get(k, k) for k in block['missing'])}")
    out += [
        f"  Console path (guidance): {block['path']['message']}",
        f"  Who deploys it: {block['how']['message']}",
        f"  Initial action: {block['action'] or '-'}. {block['effect']['message']}",
        f"  Removal: {block['removal']['message']}",
    ]
    return out
