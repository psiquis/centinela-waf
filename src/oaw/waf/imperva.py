"""Imperva Cloud WAF: a custom rule of a site, as the v2 rules API takes it.

Sources: https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/json/cloud-waf-api-v2.json
(endpoint, ``name``, ``action``, ``filter``) and Imperva's Terraform provider, whose client sends ``enabled`` to that
same endpoint although the specification does not list it:
https://github.com/imperva/terraform-provider-incapsula/blob/master/incapsula/client_incap_rule.go
Imperva's prose guides (rule syntax, rule parameters, creating a rule) moved to docs-cybersec.thalesgroup.com, which
needs a browser: they were not read, and nothing here rests on them (see ``docs/waf/imperva.md``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.queries import DOMAIN
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, json_body

_METHODS = ("GET", "POST", "PUT", "HEAD")  # those seen in Imperva's examples

# ja4: no TLS fingerprint parameter in any official source read. ua and path: whether Imperva tells upper case from
# lower case in parameter values could not be confirmed (the guides that would say so were not read). The engine
# replays with case, so the deployed rule could be wider than the tested one: both are left out until somebody tries
_CONDITIONS: dict[str, Callable[[Any], str]] = {
    "asn": lambda v: f"ASN == {int(v)}",
    "method": lambda v: f"Method == {v}",
}


def _rule_name(name: str) -> str:
    """Kept to letters, digits, spaces, periods and underscores. Whether Imperva takes a hyphen is not verified."""
    return re.sub(r"[^A-Za-z0-9 ._]", "", name.replace("-", "_"))


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "RULE_ACTION_ALERT"))
    expression = " & ".join(_CONDITIONS[c](v) for c, v in r.items())
    warnings = [msg("warn_imperva_no_expiry"), msg("warn_imperva_matching")]
    if "method" in r and r["method"] not in _METHODS:
        warnings.append(msg("warn_imperva_method", method=r["method"]))
    if action == "RULE_ACTION_CAPTCHA":
        warnings.append(msg("warn_imperva_captcha"))
    if action == "RULE_ACTION_BLOCK":
        warnings.append(msg("warn_imperva_block"))
    rule = {"name": _rule_name(name), "action": action, "filter": expression, "enabled": True}
    return CompiledRule("imperva", json_body(rule), action, warnings, expression=expression)


SPEC = WAF(
    id="imperva",
    name="Imperva Cloud WAF",
    compile_rule=_compile,
    conditions=("asn", "method"),
    rule_name=_rule_name,
    actions=(
        Action("RULE_ACTION_ALERT", "deploy_effect_logs"),
        Action("RULE_ACTION_CAPTCHA", "deploy_effect_challenge", visible=True),
        Action("RULE_ACTION_BLOCK", "deploy_effect_block", visible=True, blocks=True),
    ),
    target=(
        TargetField("site_id", "Site ID", r"[0-9]{1,12}"),
        TargetField("imperva_account", "Imperva account ID", r"[0-9]{1,12}", optional=True),
        TargetField("site_name", "Site name", DOMAIN.pattern, optional=True),
    ),
    options=("action",),
)
