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
from collections.abc import Callable, Mapping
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
HIGH = 75  # AbuseIPDB confidence from which an address counts as high
ENGINES = 5  # VirusTotal engines calling it malicious from which it counts as high
TEST_ADDRESS = "8.8.8.8"  # a public resolver: what the "Test" button asks about


@dataclass(frozen=True)
class Answer:
    """What a service says about one address, in the terms shared by all of them."""

    reported: bool  # somebody or some engine reports it
    high: bool  # with high confidence
    noise: bool = False  # it scans the whole internet: probably not aimed at this client
    benign: bool = False  # a service or scanner known to be harmless
    known: bool = True  # false: the service has nothing about it, which is not the same as clean


def _object(provider: str, value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ExternalServiceError(f"{provider}: answer without data")
    return value


def _count(provider: str, value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ExternalServiceError(f"{provider}: answer without a score")
    return value


def _abuseipdb(client: Client, address: str) -> Answer:
    answer = client.json("GET", f"/check?ipAddress={quote(address, safe='')}&maxAgeInDays=90")
    data = _object("AbuseIPDB", _object("AbuseIPDB", answer).get("data"))
    score, reports = (_count("AbuseIPDB", data.get(x)) for x in ("abuseConfidenceScore", "totalReports"))
    return Answer(reports > 0, score >= HIGH)


def _virustotal(client: Client, address: str) -> Answer:
    try:
        answer = _object("VirusTotal", client.json("GET", f"/ip_addresses/{quote(address, safe='')}"))
    except ExternalServiceError as e:
        if e.status_code == 404:  # VirusTotal holds nothing about this address
            return Answer(False, False, known=False)
        raise
    data = _object("VirusTotal", _object("VirusTotal", answer.get("data")).get("attributes"))
    engines = _count("VirusTotal", _object("VirusTotal", data.get("last_analysis_stats")).get("malicious"))
    return Answer(engines > 0, engines >= ENGINES)


def _greynoise(client: Client, address: str) -> Answer:
    try:
        answer = client.json("GET", f"/community/{quote(address, safe='')}")
    except ExternalServiceError as e:
        if e.status_code == 404:  # never seen scanning, and not a known service
            return Answer(False, False)
        raise
    data = _object("GreyNoise", answer)
    if not isinstance(data.get("noise"), bool) or not isinstance(data.get("riot"), bool):
        raise ExternalServiceError("GreyNoise: answer without data")
    bad = data.get("classification") == "malicious"
    return Answer(bad, bad, data["noise"], data["riot"] or data.get("classification") == "benign")


@dataclass(frozen=True)
class Provider:
    name: str
    url: str
    header: str  # where its API wants the key
    ask: Callable[[Client, str], Answer]
    versions: tuple[int, ...] = (4, 6)  # the IP versions it answers about


PROVIDERS = {
    "abuseipdb": Provider("AbuseIPDB", "https://api.abuseipdb.com/api/v2", "Key", _abuseipdb),
    "virustotal": Provider("VirusTotal", "https://www.virustotal.com/api/v3", "x-apikey", _virustotal),
    "greynoise": Provider("GreyNoise", "https://api.greynoise.io/v3", "key", _greynoise, (4,)),
}
Cache = dict[tuple[str, str, str], tuple[float, Answer]]  # client, provider, address -> expiry, answer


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
    headers = {p.header: key, "Accept": "application/json"}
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
        spec = PROVIDERS[provider]
        answerable = [x for x in addresses if ipaddress.ip_address(x[0]).version in spec.versions]
        checked = reported = high = noise = benign = unknown = high_requests = 0
        error = ""
        for address, requests in answerable[:ADDRESSES]:
            known = cache.get((tenant, provider, address))
            if known is None:
                left = limit - time.monotonic()
                if left <= 0:
                    error = "unavailable"
                    break
                try:
                    said = spec.ask(client_for(provider, secret, network, min(4.0, left)), address)
                except Exception as e:  # whatever fails, the alert is already stored
                    error = failure(e)
                    log.warning("%s: %s not consulted (%s)", tenant, spec.name, type(e).__name__)
                    break
                if len(cache) >= REMEMBERED:
                    cache.clear()
                cache[tenant, provider, address] = (now + KEEP, said)
            else:
                said = known[1]
            if not said.known:
                unknown += 1
                continue
            checked += 1
            reported += said.reported
            noise += said.noise
            benign += said.benign
            if said.high:
                high += 1
                high_requests += requests
        out.append({
            "provider": provider, "name": spec.name, "addresses": len(answerable), "checked": checked,
            "reported": reported, "high": high, "noise": noise, "benign": benign, "unknown": unknown,
            "high_requests_pct": round(100 * high_requests / total, 1), "error": error, "date": int(now),
        })  # fmt: skip
    return out
