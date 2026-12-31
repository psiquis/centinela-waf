"""F5 Distributed Cloud: a rule of a service policy. See ``docs/waf/f5_xc.md``.

Field names: https://docs.cloud.f5.com/docs-v2/api/service-policy (API reference) and
https://github.com/volterraedge/terraform-provider-volterra/blob/main/docs/resources/volterra_service_policy.md
(``rule_list.rules.spec``). Actions and Log Rule Evaluation:
https://docs.f5.com/distributed-cloud/how-to/app-security/service-policy/

On a single source each: ``log_rule_evaluation`` (provider only), ``ja4_tls_fingerprint`` (API reference only; the
provider has the JA3 ``tls_fingerprint_matcher``) and the text ``NEXT_POLICY`` (the console says Next Policy, the API
sample shows only ``DENY``). ``challenge_action`` is required for the provider and absent from the API sample; no page
read gives its values, so it is not written.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.model import FIELDS
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, iso, json_body

_NAME = r"[a-z0-9][a-z0-9-]{0,62}"
_WARNINGS = {
    "NEXT_POLICY": ("warn_f5_log_rule_evaluation", "warn_f5_one_rule_policy", "warn_f5_unverified_json"),
    "DENY": ("warn_f5_deny", "warn_f5_deny_test_first", "warn_f5_one_rule_policy", "warn_f5_unverified_json"),
}
_REGEX_META = re.compile(r"[\\.+*?()|\[\]{}^$]")


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "NEXT_POLICY"))
    # required by F5: a WAF action ("none": the App Firewall goes on as usual) and one choice of client, IP and ASN
    spec: dict[str, Any] = {
        "action": action, "expiration_timestamp": iso(end),
        "waf_action": {"none": {}}, "any_client": {}, "any_ip": {},
    }  # fmt: skip
    if action == "NEXT_POLICY":  # observation: the match is logged, nothing is enforced, the next rules still run
        spec["log_rule_evaluation"] = True
    if "asn" not in r:
        spec["any_asn"] = {}
    for c, v in r.items():
        if c == "ja4":
            spec["ja4_tls_fingerprint"] = {"exact_values": [v]}
        elif c == "asn":
            spec["asn_list"] = {"as_numbers": [v]}
        elif c == "method":
            spec["http_method"] = {"methods": [v]}
        elif c == "ua":
            pattern = _REGEX_META.sub(r"\\\g<0>", str(v))
            spec["headers"] = [{"name": "User-Agent", "item": {"regex_values": [f".*{pattern}.*"]}}]
        elif c == "path":
            spec["path"] = {"prefix_values": [v]}
    body = json_body({"metadata": {"name": name}, "spec": spec})
    warnings = [msg(code) for code in _WARNINGS[action]]
    if "ua" in r:
        warnings.append(msg("warn_f5_ua_case"))
    return CompiledRule("f5_xc", body, action, warnings)


SPEC = WAF(
    id="f5_xc",
    name="F5 Distributed Cloud",
    compile_rule=_compile,
    conditions=FIELDS,
    actions=(
        # observation only thanks to log_rule_evaluation, which goes with this action
        Action("NEXT_POLICY", "deploy_effect_f5_log"),
        Action("DENY", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("tenant", "F5 tenant", _NAME),
        TargetField("namespace", "Namespace", _NAME),
        TargetField("load_balancer", "HTTP load balancer", _NAME),
        TargetField("service_policy", "Service policy", r"[a-z][a-z0-9-]{0,62}"),
    ),
    options=("action",),
    template="f5_xc",
    end_in_rule=True,
)
