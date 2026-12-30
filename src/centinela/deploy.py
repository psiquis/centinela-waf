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
from functools import partial
from typing import Any

from centinela.cloudflare import PHASE
from centinela.errors import ConfigError
from centinela.i18n import server_text, text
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
    "cloudflare": (TargetField("zone_name", "Zone name", DOMAIN.pattern),
                   TargetField("account", "Account", r"[\w .@'-]{1,100}", optional=True)),
    "aws": (
        TargetField("account_id", "Account ID", r"\d{12}"),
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
        TargetField("subscription", "Subscription", _AZURE_NAME),  # the same names repeat across subscriptions
        TargetField("resource_group", "Resource group", r"[\w.()-]{1,90}"),
        TargetField("policy", "WAF policy", r"[A-Za-z][A-Za-z0-9]{0,127}"),
    ),
    "akamai": (
        TargetField("security_config", "Security configuration", r"[\w .()-]{1,100}"),
        TargetField("security_policy", "Security policy ID", r"[A-Za-z0-9_-]{1,50}"),
        TargetField("contract", "Contract ID", r"[A-Za-z0-9-]{1,40}", optional=True),
        TargetField("account_switch_key", "Account switch key", r"[A-Za-z0-9:_-]{1,60}", optional=True),
        TargetField("config_version", "Configuration version", r"\d{1,6}", optional=True),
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
        out = [x for x in out if x["key"] != "account" or x["value"]]
        out += [{"key": "zone_id", "value": zone}, {"key": "phase", "value": PHASE}]
        if zone:  # the identifier is enough to find it
            missing = [k for k in missing if k != "zone_name"]
        else:
            missing.append("zone_id")
    if waf == "akamai":
        out = [x for x in out if x["value"] or x["key"] in ("security_config", "security_policy")]
        if not (target.get("contract") or target.get("account_switch_key")):
            missing.append("contract_or_account")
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
    minimal = proposal.get("rule") is None and not proposal.get("applied")
    if minimal:
        fields, missing = [], []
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
        "fields": fields, "missing": missing, "minimal": minimal,
        "rule_name": f"centinela-{proposal['id']}" if has_rule and waf and proposal.get("id") else "",
        "order": item(msg("deploy_order_hint")),
        "path": item(msg(f"deploy_path_{waf}" if waf in TARGETS else "deploy_path_unknown")),
        "how": item(msg(how if waf else "deploy_how_unknown")),
        "action": action,
        "effect": item(msg(_EFFECTS[action]) if action in _EFFECTS else msg("deploy_effect_unknown")),
        "removal": item(remove),
    }  # fmt: skip


def labels(waf: str) -> dict[str, str]:
    """English name of each field of the block."""
    out = {f.key: f.label for f in TARGETS.get(waf, ())}
    out |= {"zone_id": "Zone ID", "phase": "Ruleset phase", "contract_or_account": "Contract ID or account switch key"}
    return out


def filled(block: Mapping[str, Any]) -> str:
    """The target in one line, for a spreadsheet."""
    return "; ".join(f"{x['key']}={x['value']}" for x in block["fields"] if x["value"])


def lines(block: Mapping[str, Any], language: str = "en") -> list[str]:
    """The block as plain text, for the command line and the notifications."""
    names, t = labels(block["waf"]), partial(text, language)

    def tr(x: Mapping[str, Any]) -> str:
        return server_text(language, x["code"], x["params"], x["message"])

    out = [t("deploy_to")]
    head = [(t("Client"), block["client"]), (t("Domain"), block["domain"]), (t("WAF"), block["waf_name"])]
    head += [(names.get(x["key"], x["key"]), x["value"]) for x in block["fields"]]
    out += [f"  {k}: {v}" for k, v in head if v]
    if block.get("minimal"):  # no rule: there is nothing to put anywhere yet
        return [*out, "  " + t("who", text=tr(block["how"]))]
    if block["missing"]:
        out.append("  " + t("not_filled", fields=", ".join(names.get(k, k) for k in block["missing"])))
    out += ["  " + t("path", text=tr(block["path"])), "  " + t("who", text=tr(block["how"]))]
    if block.get("rule_name"):
        out.append("  " + t("rule_name", name=block["rule_name"], order=tr(block["order"])))
    out += [
        "  " + t("action", action=block["action"] or "-", effect=tr(block["effect"])),
        "  " + t("removal", text=tr(block["removal"])),
    ]
    return out
