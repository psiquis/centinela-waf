"""Templates of the mail: ``{{name}}`` is replaced by a value of the alert, and that is all there is.

No conditions, no loops, no expressions: a template cannot run anything or read anything it was not given. A name
that does not exist is refused when the channel is saved, not discovered when an alert has to go out. The
replacement is made in one pass, so a value that holds ``{{...}}`` stays as it is.
"""

from __future__ import annotations

import html
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

# what a template can name, in the order the documentation lists them
VARIABLES = (
    "client", "domain", "service", "waf", "alert_id", "event", "status", "title", "details", "rule", "deploy", "link",
    "date", "ja4", "asn", "user_agent", "method", "path", "requests", "share",
)  # fmt: skip
_PLACE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,40})\s*\}\}")
_BRACES = re.compile(r"\{\{|\}\}")


def unknown(template: str) -> str:
    """What is wrong in ``template``: the first name that does not exist, or ``{{`` or ``}}`` that encloses no name.
    "" if nothing is."""
    for name in _PLACE.findall(template):
        if name not in VARIABLES:
            return "{{" + str(name) + "}}"
    left = _BRACES.search(_PLACE.sub("", template))
    return str(left.group()) if left else ""


def render(template: str, values: Mapping[str, str], *, escape: bool = False) -> str:
    """``template`` with each ``{{name}}`` replaced. ``escape``: for HTML, where a value is never markup."""

    def value(m: re.Match[str]) -> str:
        x = values.get(m.group(1), "")
        return html.escape(x) if escape else x

    return _PLACE.sub(value, template)


def sample(client: str, title: str, text: str) -> dict[str, str]:
    """Made-up values, for the test of a channel: documentation addresses and reserved numbers only."""
    return {
        "client": client, "domain": "www.example.com", "service": "example/www", "waf": "Cloudflare",
        "alert_id": "test0000", "event": "alert.created", "status": "pending", "title": title, "details": text,
        "rule": "(example rule)", "deploy": "(where to deploy it)", "link": "https://soc.example.com/#alert/test0000",
        "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"), "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
        "asn": "64500", "user_agent": "curl/", "method": "POST", "path": "/login", "requests": "1234",
        "share": "12.3%",
    }  # fmt: skip


def values_of(p: Mapping[str, Any], event: str, title: str, lines: list[str], rule_text: str, deploy: list[str]) -> dict[str, str]:  # fmt: skip
    """The values of an alert. What an alert does not have is empty. No addresses: none are kept with an alert."""
    block: Mapping[str, Any] = p.get("deploy_to") or {}
    rule = p.get("rule")
    conditions = rule.as_dict() if rule else {}
    measured: Mapping[str, Any] = (p.get("data") or {}).get("measurements") or {}
    share = measured.get("share_pct")
    return {
        "client": str(block.get("client") or ""),
        "domain": str(block.get("domain") or ""),
        "service": str(p.get("service") or ""),
        "waf": str(block.get("waf_name") or ""),
        "alert_id": str(p.get("id") or ""),
        "event": event,
        "status": str(p.get("status") or ""),
        "title": title,
        "details": "\n".join(lines),
        "rule": rule_text,
        "deploy": "\n".join(deploy),
        "link": str(p.get("link") or ""),
        "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "ja4": str(conditions.get("ja4", "")),
        "asn": str(conditions.get("asn", "")),
        "user_agent": str(conditions.get("ua", "")),
        "method": str(conditions.get("method", "")),
        "path": str(conditions.get("path", "")),
        "requests": str(measured.get("requests", "")),
        "share": f"{share}%" if share is not None else "",
    }
