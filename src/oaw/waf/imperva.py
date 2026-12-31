"""Imperva Cloud WAF: a custom rule of a site, as the v2 rules API takes it.

Source: https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/json/cloud-waf-api-v2.json
(see ``docs/waf/imperva.md``). Imperva's rule guide could not be read, hence the warnings.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from oaw.messages import msg
from oaw.queries import DOMAIN
from oaw.waf.base import WAF, Action, CompiledRule, TargetField, json_body

FILTER_LIMIT = 400  # stated for the v1 add operation; assumed for v2
_REGEX_CHARS = re.compile(r"[\\.^$*+?()\[\]{}|]")
_METHODS = ("GET", "POST", "PUT", "HEAD")  # those seen in Imperva's examples


def _quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


# ja4 is absent: no TLS fingerprint parameter in any official source
_CONDITIONS: dict[str, Callable[[Any], str]] = {
    "asn": lambda v: f"ASN == {int(v)}",
    "ua": lambda v: f"User-Agent contains {_quoted(v)}",
    "method": lambda v: f"Method == {v}",
    "path": lambda v: f"URL contains {_quoted('^' + v)}",
}


def _compile(r: Mapping[str, Any], name: str, op: Mapping[str, Any], end: datetime) -> CompiledRule:
    action = str(op.get("action", "RULE_ACTION_ALERT"))
    expression = " & ".join(_CONDITIONS[c](v) for c, v in r.items())
    warnings = [msg("warn_imperva_no_expiry"), msg("warn_imperva_syntax"), msg("warn_imperva_matching")]
    if "method" in r and r["method"] not in _METHODS:
        warnings.append(msg("warn_imperva_method", method=r["method"]))
    if "path" in r:
        warnings.append(msg("warn_imperva_path"))
        if _REGEX_CHARS.search(r["path"]):
            warnings.append(msg("warn_imperva_path_regex"))
    texts = [str(r[c]) for c in ("ua", "path") if c in r]
    if any('"' in x or "\\" in x or not (x.isascii() and x.isprintable()) for x in texts):
        warnings.append(msg("warn_imperva_escaping"))
    if len(expression) > FILTER_LIMIT:
        warnings.append(msg("warn_imperva_filter_long", length=len(expression), maximum=FILTER_LIMIT))
    if action == "RULE_ACTION_CAPTCHA":
        warnings.append(msg("warn_imperva_captcha"))
    if action == "RULE_ACTION_BLOCK":
        warnings.append(msg("warn_imperva_block"))
    rule = {"name": name, "action": action, "filter": expression, "enabled": True}
    return CompiledRule("imperva", json_body(rule), action, warnings)


SPEC = WAF(
    id="imperva",
    name="Imperva Cloud WAF",
    compile_rule=_compile,
    conditions=("asn", "ua", "method", "path"),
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
