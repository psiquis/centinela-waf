"""Where the traffic of each WAF can be read from through the vendor's own API, and what that gives.

Keyed by WAF identifier, without importing the WAF modules: a WAF can be listed here before it has one.
The reasons and the sources of every entry are in ``docs/log-sources.md``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from oaw.messages import msg
from oaw.model import FIELDS

YES, DEPENDS, NO = "yes", "depends", "no"
SIEM_TYPES = ("splunk", "opensearch", "xsiam")


@dataclass(frozen=True)
class LogSource:
    """What the own API of one WAF gives. ``conditions``: those of the five that are not "no"."""

    status: str  # stable | experimental | planned | unavailable
    note: str  # message code
    source_type: str = ""  # connection type; empty if there is none
    sampled: bool = False
    conditions: dict[str, str] = field(default_factory=dict)
    status_field: str = NO
    waf_action: str = NO

    @property
    def available(self) -> bool:
        return bool(self.source_type)


def _fed(*yes: str, depends: tuple[str, ...] = ()) -> dict[str, str]:
    return {c: YES if c in yes else DEPENDS if c in depends else NO for c in FIELDS}


CAPABILITIES: dict[str, LogSource] = {
    "cloudflare": LogSource(
        "stable", "log_note_cloudflare", "cloudflare", sampled=True,
        conditions=_fed("asn", "ua", "method", "path", depends=("ja4",)), status_field=YES,
    ),
    "aws": LogSource(
        "experimental", "log_note_aws", "aws_logs",
        conditions=_fed("ua", "method", "path", depends=("asn", "ja4")), waf_action=YES,
    ),
    "azure_fd": LogSource(
        "experimental", "log_note_azure_fd", "azure_logs",
        conditions=_fed("ja4", "ua", "method", "path"), status_field=YES,
    ),
    "azure_appgw": LogSource(
        "experimental", "log_note_azure_appgw", "azure_logs",
        conditions=_fed("ua", "method", "path"), status_field=YES, waf_action=YES,
    ),
    "gcp_armor": LogSource("planned", "log_note_gcp_armor"),
    "akamai": LogSource("unavailable", "log_note_akamai"),
    "f5_xc": LogSource(
        "experimental", "log_note_f5_xc", "f5_xc", sampled=True, conditions=_fed(*FIELDS), status_field=YES, waf_action=DEPENDS,
    ),
    "f5_bigip": LogSource("unavailable", "log_note_f5_bigip"),
    "imperva": LogSource("unavailable", "log_note_imperva"),
    "fastly": LogSource("unavailable", "log_note_fastly"),
}  # fmt: skip

# connection types that read from a vendor's API -> the WAFs they can read
API_TYPES: dict[str, tuple[str, ...]] = {
    t: tuple(w for w, c in CAPABILITIES.items() if c.source_type == t)
    for t in dict.fromkeys(c.source_type for c in CAPABILITIES.values() if c.source_type)
}

# also read by the browser, which wants - / ( ) escaped inside brackets
_NAME = r"[a-z0-9][a-z0-9\-]{0,62}"
_HOST = r"(?=.{4,253}$)[a-z0-9\-]+(?:\.[a-z0-9\-]+)+"


def _field(key: str, pattern: str, placeholder: str, required: bool = True) -> dict[str, Any]:
    return {"key": key, "required": required, "pattern": pattern, "placeholder": placeholder}


# what a service says about its own logs, and what a connection cannot do without
SERVICE_FIELDS: dict[str, list[dict[str, Any]]] = {
    "cloudflare": [],
    "f5_xc": [
        _field("namespace", _NAME, "shop-prod"),
        _field("load_balancer", _NAME, "www-shop", required=False),
    ],
    "azure_logs": [
        _field("host", _HOST, "www.example.com"),
        _field("resource_id", r"/subscriptions/[A-Za-z0-9._\/\(\)\-]{1,400}", "/subscriptions/…", required=False),
    ],
    "aws_logs": [
        _field("log_group", r"aws-waf-logs-[A-Za-z0-9_.\/#\-]{0,498}", "aws-waf-logs-shop"),
        _field("host", _HOST, "www.example.com"),
    ],
}
CONNECTION_REQUIRED: dict[str, list[str]] = {
    "cloudflare": [],
    "f5_xc": ["url"],
    "azure_logs": ["tenant_id", "client_id", "workspace_id"],
    "aws_logs": ["region", "access_key_id"],
}


def fed_conditions(waf: str) -> set[str]:
    """The conditions the vendor's API can feed for that WAF."""
    c = CAPABILITIES.get(waf)
    return {k for k, v in c.conditions.items() if v != NO} if c else set()


def public() -> dict[str, dict[str, Any]]:
    """As the API gives it to the pages."""
    out = {}
    for waf, c in CAPABILITIES.items():
        out[waf] = {
            "available": c.available, "source_type": c.source_type or None, "status": c.status, "note": c.note,
            "note_text": str(msg(c.note)), "sampled": c.sampled,
            "conditions": {k: c.conditions.get(k, NO) for k in FIELDS},
            "fields": {"status": c.status_field, "waf_action": c.waf_action},
        }  # fmt: skip
    return out


def public_api_sources() -> dict[str, dict[str, Any]]:
    return {
        t: {
            "connection_required": CONNECTION_REQUIRED[t], "secret_required": True,
            "service_fields": SERVICE_FIELDS[t], "sites": t == "f5_xc",
        }
        for t in API_TYPES
    }  # fmt: skip
