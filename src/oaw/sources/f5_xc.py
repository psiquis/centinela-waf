"""F5 Distributed Cloud access logs through its API. Implemented from the vendor's documentation and never run
against a real tenant.

The logs are sampled by F5 (rate-adaptive) and kept 7 days, so every count is a count of sampled records.
The path of the log API, the query syntax and the ``logs`` array are documented
(https://docs.cloud.f5.com/docs/how-to/others/get-access-logs and
https://docs.cloud.f5.com/docs/reference/api-ref/ves-io-schema-log-customapi-accesslogqueryv2). The name of the
virtual host of a load balancer and the response of the listings are not: they are all in this module, to be
corrected in one place.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import quote

from oaw.errors import SourceError
from oaw.http import Client, Network
from oaw.messages import msg
from oaw.sources.common import moment, secret_of, setting

# UNVERIFIED field names (from the access log reference, never seen in a real response). A service can
# correct one without touching the code: source.fields = { status = "response_code" }.
# F5's "waf_action" is not read: it is what the engine recommended, not what was done. "oaw_blocked" is ours, set
# from the response code: 0 means the request was blocked
# (https://docs.f5.com/distributed-cloud/reference/access-logs-ref/).
# There is no "n": each record is one request, and a record cannot say it is worth more.
FIELDS = {
    "ip": "src_ip",
    "asn": "as_number",
    "ja4": "ja4_tls_fingerprint",
    "ua": "user_agent",
    "method": "method",
    "path": "req_path",
    "status": "rsp_code",
    "waf_action": "oaw_blocked",
}
TIME_FIELD = "time"  # UNVERIFIED
RECORDS = "logs"  # name of the array of records in the response
ACCESS_LOGS = "/api/data/namespaces/{namespace}/access_logs"
NAMESPACES = "/api/web/namespaces"  # UNVERIFIED
LOAD_BALANCERS = "/api/config/namespaces/{namespace}/http_loadbalancers"  # UNVERIFIED
QUERY = '{{vh_name="ves-io-http-loadbalancer-{load_balancer}"}}'  # UNVERIFIED: the "ves-io-http-loadbalancer-" prefix
PAGE = 500  # documented maximum of records per response
MAX_PAGES = 20_000
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


def _client(cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None) -> Client:
    token = secret_of(cfg, env)
    return Client(
        str(cfg["url"]), {"Authorization": f"APIToken {token}"}, ca=cfg.get("ca"),
        allow_http=bool(cfg.get("allow_http")), wait=float(cfg.get("wait", 60)), attempts=5,
        pause=float(cfg.get("pause", 1.0)), network=network, name="F5 Distributed Cloud",
    )  # fmt: skip


def _names(response: Any) -> list[str]:
    try:
        found = sorted({str(x["name"]) for x in response["items"]})
    except (KeyError, TypeError) as e:
        raise SourceError(msg("f5_unexpected")) from e
    return [x for x in found if _NAME.fullmatch(x)]


class F5Listing:
    """Namespaces and HTTP load balancers, to choose from."""

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        self.http = _client(cfg, env, network)

    def namespaces(self) -> list[str]:
        return _names(self.http.json("GET", NAMESPACES))

    def load_balancers(self, namespace: str) -> list[str]:
        return _names(self.http.json("GET", LOAD_BALANCERS.format(namespace=quote(namespace, safe=""))))


class F5AccessLogs:
    by_ranges = True
    sampled = True

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        self.namespace = setting(cfg, "namespace", _NAME)
        self.load_balancer = setting(cfg, "load_balancer", _NAME, optional=True)  # empty: all of the namespace
        self.http = _client(cfg, env, network)
        self.listing = F5Listing(cfg, env, network)
        self.pause = float(cfg.get("pause", 0.2))
        self.status_field = str((cfg.get("fields") or {}).get("status", FIELDS["status"]))

    def _balancers(self) -> list[str]:
        if self.load_balancer:
            return [self.load_balancer]
        found = self.listing.load_balancers(self.namespace)
        if not found:
            raise SourceError(msg("f5_no_load_balancers", namespace=self.namespace))
        return found

    def _pages(self, load_balancer: str, since: int, until: int) -> Iterator[dict[str, Any]]:
        body: dict[str, Any] = {
            "namespace": self.namespace, "query": QUERY.format(load_balancer=load_balancer),
            "start_time": _iso(since), "end_time": _iso(until), "limit": PAGE, "sort": "DESCENDING",
            "search_after": True, "aggs": {},
        }  # fmt: skip
        path = ACCESS_LOGS.format(namespace=quote(self.namespace, safe=""))
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            r = self.http.json("POST", path, body)
            if not isinstance(r, Mapping) or not isinstance(r.get(RECORDS), list):
                raise SourceError(msg("f5_unexpected"))
            for raw in r[RECORDS]:
                record = _record(raw)
                if record:
                    blocked = str(record.get(self.status_field)) == "0"
                    record["oaw_blocked"] = "blocked" if blocked else "not_blocked"
                yield record
            following = r.get("last_sort_values")
            if not following or not r[RECORDS]:
                return
            mark = json.dumps(following, sort_keys=True)
            if mark in seen:  # the same page over and over: better to fail than to count it twice
                raise SourceError(msg("f5_unexpected"))
            seen.add(mark)
            if isinstance(following, Mapping) and "last_doc_id" in following:
                # it comes as a number and is sent back as text
                # (https://docs.cloud.f5.com/docs-v2/platform/reference/scroll-api-changes)
                following = {**following, "last_doc_id": str(following["last_doc_id"])}
            body = {**body, "sort_values": following}
            time.sleep(self.pause)
        raise SourceError(msg("logs_too_much_per_minute"))

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        for name in self._balancers():
            yield from self._pages(name, since, until)

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        for r in self.read(since, until):
            yield moment(r, TIME_FIELD), r


def _iso(t: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _record(raw: Any) -> dict[str, Any]:
    """A record may come as an object or as JSON text. Anything else counts as an unreadable record."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {}
    return raw if isinstance(raw, dict) else {}
