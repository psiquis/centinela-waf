"""Everything that is said to Cloudflare: domains, traffic and rules.

It is the only WAF OAW connects to. Reading needs a read-only token. Writing is
optional, has to be enabled in the configuration and is always started by a person.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar

from oaw.errors import ExternalServiceError, SourceError
from oaw.http import Client, Network
from oaw.locks import Locks
from oaw.messages import msg

log = logging.getLogger("oaw")

API = "https://api.cloudflare.com/client/v4"
PHASE = "http_request_firewall_custom"
ZONE_RE = re.compile(r"[0-9a-f]{32}")
READ_PERMISSIONS = ("Zone > Zone > Read", "Zone > Analytics > Read")
WRITE_PERMISSION = "Zone > Zone WAF > Edit"
_ZONES = Locks()  # two rules at once in a zone without rules would create two rule sets


@dataclass(frozen=True)
class Zone:
    id: str
    name: str
    plan: str

    @property
    def enterprise(self) -> bool:
        return self.plan == "enterprise"


class Cloudflare:
    def __init__(
        self,
        token: str,
        url: str = API,
        *,
        allow_http: bool = False,
        pause: float = 1.1,
        network: Network | None = None,
    ):
        hdr = {"Authorization": f"Bearer {token}"}
        common: dict[str, Any] = {"allow_http": allow_http, "network": network, "name": "Cloudflare"}
        self.http = Client(url, hdr, rejection=msg("cloudflare_check_token"), **common)
        # creating a rule is not retried blindly: it could end up duplicated
        self.write = Client(url, hdr, attempts=1, rejection_code="remote_rejects_write", **common)
        self.reading_rules = Client(url, hdr, rejection_code="remote_rejects_read", **common)
        self.pause, self._last = pause, 0.0

    # --- domains -------------------------------------------------------------------

    def zones(self) -> list[Zone]:
        out, page = [], 1
        while True:
            r = self.http.json("GET", f"/zones?status=active&per_page=50&page={page}")
            for z in r["result"]:
                plan = str((z.get("plan") or {}).get("legacy_id") or "free")
                out.append(Zone(z["id"], z["name"], plan))
            if page >= int((r.get("result_info") or {}).get("total_pages") or 1):
                return sorted(out, key=lambda z: z.name)
            page += 1

    # --- traffic -------------------------------------------------------------------

    def graphql(self, query: str, variables: Mapping[str, Any]) -> dict[str, Any]:
        # the default limit is 300 queries every five minutes
        wait = self.pause - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        r = self.http.json("POST", "/graphql", {"query": query, "variables": variables})
        if r.get("errors"):
            log.error("Cloudflare Analytics: %s", " ".join(str(r["errors"][0].get("message")).split())[:300])
            if "sampleInterval" in str(r["errors"][0].get("message")):
                raise _NoSampleInterval("Cloudflare Analytics does not return the sample interval")
            if "ja4" in str(r["errors"][0].get("message")):
                public = "The plan of that domain does not give access to JA4 in analytics."
                raise SourceError("Cloudflare Analytics does not give access to ja4 on that domain", public=public)
            public = "Cloudflare did not accept the analytics query. The detail is in the server log."
            raise SourceError("Cloudflare Analytics returned an error", public=public)
        zones = r["data"]["viewer"]["zones"]
        if not zones:
            raise SourceError(msg("analytics_unreadable"))
        return dict(zones[0])

    # --- rules ---------------------------------------------------------------------

    def _rule_set(self, zone: str, client: Client | None = None) -> dict[str, Any] | None:
        """``client`` decides what a refusal says: while creating a rule, it is the write permission that counts."""
        try:
            r = (client or self.reading_rules).json("GET", f"/zones/{zone}/rulesets/phases/{PHASE}/entrypoint")
        except ExternalServiceError as e:
            if e.status_code == 404:
                return None
            raise
        return dict(r["result"])

    def rules(self, zone: str) -> list[dict[str, str]]:
        """The custom rules of the zone, with what is needed to recognise and withdraw our own."""
        current = self._rule_set(zone)
        if current is None:
            return []
        return [
            {"ref": str(x.get("ref") or ""), "description": str(x.get("description") or ""), "zone": zone,
             "rule_set": str(current["id"]), "rule": str(x["id"])}
            for x in current.get("rules") or []
        ]  # fmt: skip

    def apply_rule(self, zone: str, ref: str, expression: str, action: str, description: str) -> dict[str, str]:
        """Adds the rule at the end of the custom rules. If it was already there, it is not repeated."""
        with _ZONES.holding(zone):
            return self._apply(zone, ref, expression, action, description)

    def _apply(self, zone: str, ref: str, expression: str, action: str, description: str) -> dict[str, str]:
        rule = {"ref": ref, "description": description, "expression": expression, "action": action, "enabled": True}
        current = self._rule_set(zone, self.write)
        if current is None:
            body = {"name": "default", "kind": "zone", "phase": PHASE, "rules": [rule]}
            current = self.write.json("POST", f"/zones/{zone}/rulesets", body)["result"]
        elif not any(x.get("ref") == ref for x in current.get("rules") or []):
            current = self.write.json("POST", f"/zones/{zone}/rulesets/{current['id']}/rules", rule)["result"]
        for x in current.get("rules") or []:
            if x.get("ref") == ref:
                return {"zone": zone, "rule_set": str(current["id"]), "rule": str(x["id"])}
        raise ExternalServiceError(msg("cloudflare_unconfirmed"))

    def withdraw(self, where: Mapping[str, str]) -> None:
        try:
            self.write.json("DELETE", f"/zones/{where['zone']}/rulesets/{where['rule_set']}/rules/{where['rule']}")
        except ExternalServiceError as e:
            if e.status_code != 404:  # if someone deleted it by hand, it is already done
                raise


def _observed(group: Mapping[str, Any]) -> int:
    """Requests behind an estimated count: the count over its sample interval, and at least one."""
    count = int(group["count"])
    try:
        interval = float((group.get("avg") or {}).get("sampleInterval") or 1)
    except (TypeError, ValueError):
        interval = 1.0
    return max(1, round(count / max(1.0, interval))) if count > 0 else count


_QUERY = """query ($zone: string, $filter: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject, $limit: uint64!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    httpRequestsAdaptiveGroups(filter: $filter, limit: $limit) { count %s dimensions { %s } } } } }"""
_INTERVAL = "avg { sampleInterval }"  # one request in so many was sampled to estimate each count


class _NoSampleInterval(SourceError):
    """The dataset does not say how it was sampled: the counts are read as before, without that figure."""


_LIMITS = """query ($zone: string) { viewer { zones(filter: {zoneTag: $zone}) { settings {
  httpRequestsAdaptiveGroups { enabled maxDuration maxPageSize notOlderThan } } } } }"""


class Analytics:
    """Traffic of a domain from the analytics API, without going through a SIEM.

    Cloudflare samples this data when there is much of it, so the counts are estimates scaled up from the sample.
    Each group is read with its sample interval and delivered with ``sample``, the requests really observed:
    the collateral bound is computed on those. It is good for a proof of concept. To decide seriously, use the
    full logs.
    """

    FIELDS: ClassVar[dict[str, str]] = {
        "ip": "clientIP", "asn": "clientAsn", "ja4": "ja4", "ua": "userAgent",
        "method": "clientRequestHTTPMethodName", "path": "clientRequestPath", "status": "edgeResponseStatus",
        "n": "n", "sample": "sample",
    }  # fmt: skip

    def __init__(self, api: Cloudflare, zone: str, with_ja4: bool):
        self.api, self.zone = api, zone
        self.dims = [v for k, v in self.FIELDS.items() if k not in ("n", "sample") and (k != "ja4" or with_ja4)]
        self._limits: dict[str, int] | None = None
        self._interval = _INTERVAL

    def _lim(self) -> dict[str, int]:
        if self._limits is None:
            s = self.api.graphql(_LIMITS, {"zone": self.zone})["settings"]["httpRequestsAdaptiveGroups"]
            if not s.get("enabled"):
                raise SourceError(msg("analytics_missing"))
            self._limits = {k: int(s[k]) for k in ("maxDuration", "maxPageSize", "notOlderThan")}
        return self._limits

    def _chunk(self, since: int, until: int, dims: list[str]) -> Iterator[dict[str, Any]]:
        def iso(t: int) -> str:
            return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        lim = self._lim()
        if until - since > lim["maxDuration"]:
            yield from self._share(since, until, dims)
            return
        filter_value = {"datetime_geq": iso(since), "datetime_lt": iso(until), "requestSource": "eyeball"}
        variables = {"zone": self.zone, "filter": filter_value, "limit": lim["maxPageSize"]}
        try:
            rows = self.api.graphql(_QUERY % (self._interval, " ".join(dims)), variables)["httpRequestsAdaptiveGroups"]
        except _NoSampleInterval:
            log.warning("Cloudflare Analytics: no sample interval for zone %s, counts are taken as observed", self.zone)
            self._interval = ""
            rows = self.api.graphql(_QUERY % ("", " ".join(dims)), variables)["httpRequestsAdaptiveGroups"]
        if len(rows) < lim["maxPageSize"]:
            yield from ({**f["dimensions"], "n": f["count"], "sample": _observed(f)} for f in rows)
        elif until - since <= 60:
            raise SourceError(msg("analytics_too_much"))
        else:  # full page: something may be missing, split in half
            yield from self._share(since, until, dims)

    def _share(self, since: int, until: int, dims: list[str]) -> Iterator[dict[str, Any]]:
        middle = since + max(60, (until - since) // 2 // 60 * 60)
        yield from self._chunk(since, middle, dims)
        yield from self._chunk(middle, until, dims)

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        try:
            yield from self._chunk(since, until, self.dims)
        except (KeyError, TypeError) as e:
            raise SourceError(msg("analytics_unexpected")) from e

    by_ranges: bool = True

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        """A long range in one go, with the minute of each group. Without the IP, which is not stored."""
        dims = [d for d in self.dims if d != "clientIP"] + ["datetimeMinute"]
        try:
            for f in self._chunk(since, until, dims):
                yield int(datetime.fromisoformat(f.pop("datetimeMinute")).timestamp()), f
        except (KeyError, TypeError, ValueError) as e:
            raise SourceError(msg("analytics_unexpected")) from e
