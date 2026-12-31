"""AWS WAF (WAFv2): a rule of a web ACL, as its JSON editor and its SDKs take it. See ``docs/waf/aws.md``."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.model import FIELDS
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, bad_target, json_body

# rules run from the lowest priority; 0 is the one a web ACL is likely to have taken already
_PRIORITY = 100
_WARNINGS = {
    "Count": (),
    "Challenge": ("warn_aws_challenge",),
    "Captcha": ("warn_aws_challenge",),
    "Block": ("warn_aws_block",),
}


def _match(field_name: dict[str, Any], position: str, value: str) -> dict[str, Any]:
    return {"ByteMatchStatement": {
        "FieldToMatch": field_name, "PositionalConstraint": position, "SearchString": value,
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}  # fmt: skip


_CONDITIONS: dict[str, Callable[[Any], dict[str, Any]]] = {
    "ja4": lambda v: _match({"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}, "EXACTLY", v),
    "asn": lambda v: {"AsnMatchStatement": {"AsnList": [v]}},
    "method": lambda v: _match({"Method": {}}, "EXACTLY", v),
    "ua": lambda v: _match({"SingleHeader": {"Name": "user-agent"}}, "CONTAINS", v),
    "path": lambda v: _match({"UriPath": {}}, "STARTS_WITH", v),
}


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "Count"))
    priority = int(op.get("priority", _PRIORITY))
    parts = [_CONDITIONS[c](v) for c, v in r.items()]
    rule = {
        "Name": name,
        "Priority": priority,
        "Statement": parts[0] if len(parts) == 1 else {"AndStatement": {"Statements": parts}},
        "Action": {action: {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name},
    }  # fmt: skip
    warnings = [msg(code) for code in _WARNINGS[action]]
    warnings.append(msg("warn_aws_priority", priority=priority))
    if "ja4" in r:
        warnings.append(msg("warn_aws_ja4"))
    if "asn" in r:
        warnings.append(msg("warn_aws_forwarded_ip"))
    if set(r) - {"asn"}:
        warnings.append(msg("warn_aws_searchstring"))
    return CompiledRule("aws", json_body(rule), action, warnings)


def _check(target: Mapping[str, str]) -> None:
    region, scope, arn = target.get("region"), target.get("scope"), target.get("arn")
    if scope == "CLOUDFRONT" and region and region != "us-east-1":
        raise bad_target(msg("target_cloudfront_region"))
    if arn:
        part = arn.split(":")
        kind = part[5].partition("/")[0]
        if (region and part[3] != region) or (scope and (kind == "global") != (scope == "CLOUDFRONT")):
            raise bad_target(msg("target_arn_mismatch"))


SPEC = WAF(
    id="aws",
    name="AWS WAF",
    compile_rule=_compile,
    conditions=FIELDS,
    actions=(
        Action("Count", "deploy_effect_logs"),
        Action("Challenge", "deploy_effect_challenge", visible=True),
        Action("Captcha", "deploy_effect_challenge", visible=True),
        Action("Block", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("account_id", "Account ID", r"\d{12}"),
        TargetField("web_acl", "Web ACL", r"[A-Za-z0-9_-]{1,128}"),
        TargetField("scope", "Scope", choices=("REGIONAL", "CLOUDFRONT")),
        TargetField("region", "Region", r"[a-z]{2}(-[a-z]+)+-\d"),
        TargetField(
            "arn",
            "Web ACL ARN",
            r"arn:aws[a-z-]*:wafv2:[a-z0-9-]+:\d{12}:(regional|global)/webacl/[A-Za-z0-9_-]{1,128}/[A-Za-z0-9-]{1,64}",
            optional=True,
        ),
    ),
    options=("action", "priority"),
    template="cloudfront",
    priority=(0, 10_000_000),
    check_target=_check,
)
