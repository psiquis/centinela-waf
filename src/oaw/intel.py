"""Threat intelligence about the addresses behind an alert, asked with the API key of each client.

OAW does not store the addresses of the traffic, and this does not change it: the busiest ones of a window are asked
while the window is still in memory, and the alert keeps only totals. The answers are remembered in memory for a few
hours, per client, so that the same address does not use up the client's daily allowance again.

What comes back is context for whoever decides. It writes no rule and approves nothing.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from oaw.errors import ExternalServiceError
from oaw.http import Client, Network
from oaw.inventory import tenant_prefix
from oaw.store import Store

log = logging.getLogger("oaw")

SETTING = "intel:"  # followed by the client
ADDRESSES = 20  # the busiest of an alert that are asked about
BUDGET = 10.0  # seconds for all of them: an alert is never waiting for this, the next service is
KEEP = 6 * 3600  # how long an answer is remembered
REMEMBERED = 10_000
HIGH = 75  # abuse confidence from which an address counts as high
TEST_ADDRESS = "8.8.8.8"  # a public resolver: what the "Test" button asks about


@dataclass(frozen=True)
class Provider:
    name: str
    url: str

    def score(self, client: Client, address: str) -> tuple[int, int]:
        """Abuse confidence (0 to 100) and number of reports of one address in the last 90 days."""
        answer = client.json("GET", f"/check?ipAddress={quote(address, safe='')}&maxAgeInDays=90")
        data = answer.get("data") if isinstance(answer, dict) else None
        if not isinstance(data, dict):
            raise ExternalServiceError(f"{self.name}: answer without data")
        score, reports = data.get("abuseConfidenceScore"), data.get("totalReports")
        if not isinstance(score, int) or not isinstance(reports, int):
            raise ExternalServiceError(f"{self.name}: answer without a score")
        return max(0, min(100, score)), max(0, reports)


PROVIDERS = {"abuseipdb": Provider("AbuseIPDB", "https://api.abuseipdb.com/api/v2")}
Cache = dict[tuple[str, str, str], tuple[float, int, int]]  # client, provider, address -> expiry, score, reports


def secret_name(tenant: str, provider: str) -> str:
    """Two underscores: no connection of the client can be called like this."""
    return tenant_prefix(tenant) + "_INTEL_" + provider.upper()


def configured(db: Store, tenant: str) -> dict[str, dict[str, Any]]:
    """What the client has saved: for each provider, whether it is on and the variable that holds its key."""
    saved = json.loads(db.setting(SETTING + tenant) or "{}")
    return {k: v for k, v in saved.items() if k in PROVIDERS}


def save(db: Store, tenant: str, settings: Mapping[str, Any]) -> None:
    if settings:
        db.set_setting(SETTING + tenant, json.dumps(settings))
    else:
        db.remove_setting(SETTING + tenant)


def client_for(provider: str, key: str, network: Network | None, wait: float) -> Client:
    p = PROVIDERS[provider]
    headers = {"Key": key, "Accept": "application/json"}
    return Client(p.url, headers, wait=wait, attempts=1, network=network, name=p.name)


def public_addresses(counts: Mapping[str, int]) -> list[tuple[str, int]]:
    """The addresses that can be asked about, busiest first. Private and reserved ones never leave."""
    out = []
    for text, requests in counts.items():
        try:
            address = ipaddress.ip_address(text.strip())
        except ValueError:
            continue
        if address.is_global and not address.is_multicast:
            out.append((str(address), requests))
    return sorted(out, key=lambda x: (-x[1], x[0]))


def failure(e: Exception) -> str:
    status = getattr(e, "status_code", 0)
    return "key" if status in (401, 403) else "quota" if status == 429 else "unavailable"


def lookup(
    db: Store, tenant: str, env: Mapping[str, str], network: Network | None,
    counts: Mapping[str, int], total: int, cache: Cache,
) -> list[dict[str, Any]]:  # fmt: skip
    """One entry of totals for each provider the client has on. ``counts``: requests of each address of the alert."""
    addresses = public_addresses(counts)
    if not addresses or total <= 0:
        return []
    out = []
    now = time.time()
    for key in [k for k, v in cache.items() if v[0] < now]:
        del cache[key]
    for provider, settings in configured(db, tenant).items():
        secret = env.get(str(settings.get("secret_env", "")), "")
        if not settings.get("enabled") or not secret:
            continue
        limit = time.monotonic() + BUDGET
        checked = reported = high = high_requests = 0
        error = ""
        for address, requests in addresses[:ADDRESSES]:
            known = cache.get((tenant, provider, address))
            if known is None:
                left = limit - time.monotonic()
                if left <= 0:
                    error = "unavailable"
                    break
                try:
                    client = client_for(provider, secret, network, min(4.0, left))
                    score, reports = PROVIDERS[provider].score(client, address)
                except Exception as e:  # whatever fails, the alert is already stored
                    error = failure(e)
                    log.warning("%s: %s not consulted (%s)", tenant, PROVIDERS[provider].name, type(e).__name__)
                    break
                if len(cache) >= REMEMBERED:
                    cache.clear()
                cache[tenant, provider, address] = (now + KEEP, score, reports)
            else:
                _, score, reports = known
            checked += 1
            reported += reports > 0
            if score >= HIGH:
                high += 1
                high_requests += requests
        out.append({
            "provider": provider, "name": PROVIDERS[provider].name, "addresses": len(addresses), "checked": checked,
            "reported": reported, "high": high, "high_requests_pct": round(100 * high_requests / total, 1),
            "error": error, "date": int(now),
        })  # fmt: skip
    return out
