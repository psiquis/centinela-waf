"""A fake Cloudflare account, with the same routes as the real API.

"centinela panel --demo" and the tests use it: that way the same code is exercised as against Cloudflare.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import numpy as np

from centinela.simulator import ATTACKS, legit

TOKEN = "demo"
DOMAINS = {
    "a" * 32: ("shop.example", "enterprise", "scanner"),
    "b" * 32: ("blog.example", "free", "scanner"),
    "c" * 32: ("customers.example", "business", "mimic"),
}
STEP = 600


class DemoAccount:
    def __init__(
        self, now: int | None = None, by_window: int = 260, page: int = 10_000, *, spare_domain: bool = False
    ):
        # a domain nobody watches yet: on a server each one belongs to one client, and a new client needs its own
        self.domains = DOMAINS | ({"d" * 32: ("new.example", "business", "scanner")} if spare_domain else {})
        # the attack falls in the last closed window at start-up
        self.attack = ((now or int(time.time())) - 300) // STEP * STEP - STEP
        self.by_window, self.page = by_window, page
        self.rules: dict[str, list[dict[str, Any]]] = {}
        self._cache: dict[tuple[str, int], list[dict[str, Any]]] = {}
        account = self

        class H(BaseHTTPRequestHandler):
            def _respond(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else {}
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    status_code, r = 403, {"success": False, "errors": [{"message": "invalid token"}]}
                else:
                    status_code, r = account.dispatch(self.command, self.path, body)
                data = json.dumps(r).encode()
                self.send_response(status_code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = _respond

            def log_message(self, *a: Any) -> None: ...

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.http.shutdown()
        self.http.server_close()

    def events(self, zone: str, t: int) -> list[dict[str, Any]]:
        key = (zone, t // STEP % 144)  # one day that repeats: enough for the demo
        if key not in self._cache:
            n = int(self.by_window * (1 + 0.45 * math.sin((t % 86_400) / 86_400 * 2 * math.pi - 1.8)))
            self._cache[key] = legit(np.random.default_rng(int(zone[0], 16) * 1_000 + key[1]), n)
        if t == self.attack:
            return self._cache[key] + ATTACKS[self.domains[zone][2]](np.random.default_rng(7))
        return self._cache[key]

    def dispatch(self, method: str, url_path: str, body: dict[str, Any]) -> tuple[int, Any]:
        if url_path.startswith("/zones?"):
            zones = [{"id": i, "name": n, "plan": {"legacy_id": p}} for i, (n, p, _) in self.domains.items()]
            return 200, {"result": zones, "result_info": {"total_pages": 1}}
        if url_path == "/graphql":
            return 200, self._graphql(body)
        m = re.fullmatch(r"/zones/(\w{32})/rulesets(/.*)?", url_path)
        if not m or m[1] not in self.domains:
            return 404, {}
        zone, rest = m[1], m[2] or ""
        if method == "GET" and rest.endswith("/entrypoint"):
            return (200, self._rule_set(zone)) if zone in self.rules else (404, {})
        if method == "POST" and not rest:
            self.rules[zone] = [{**r, "id": f"r{i}"} for i, r in enumerate(body["rules"])]
            return 200, self._rule_set(zone)
        if method == "POST":
            self.rules[zone].append({**body, "id": f"r{time.monotonic_ns()}"})
            return 200, self._rule_set(zone)
        remaining = [r for r in self.rules.get(zone, []) if r["id"] != rest.rsplit("/", 1)[-1]]
        if len(remaining) == len(self.rules.get(zone, [])):
            return 404, {}
        self.rules[zone] = remaining
        return 200, self._rule_set(zone)

    def _rule_set(self, zone: str) -> dict[str, Any]:
        return {"result": {"id": f"ruleset-{zone[0]}", "rules": self.rules[zone]}}

    def _graphql(self, body: dict[str, Any]) -> dict[str, Any]:
        v, q = body["variables"], body["query"]
        if v["zone"] not in self.domains:
            return {"data": {"viewer": {"zones": []}}, "errors": None}
        if "settings" in q:
            lim = {"enabled": True, "maxDuration": 86_400, "maxPageSize": self.page, "notOlderThan": 31 * 86_400}
            return _zones({"settings": {"httpRequestsAdaptiveGroups": lim}})
        dims = q.split("dimensions {")[1].split("}")[0].split()
        if "ja4" in dims and self.domains[v["zone"]][1] != "enterprise":
            return {"data": None, "errors": [{"message": "zone does not have access to the field ja4"}]}
        since, until = (
            int(datetime.fromisoformat(v["filter"][k]).timestamp()) for k in ("datetime_geq", "datetime_lt")
        )
        mapping = {"clientIP": "ip", "clientAsn": "asn", "ja4": "ja4", "userAgent": "ua",
                "clientRequestHTTPMethodName": "method", "clientRequestPath": "path",
                "edgeResponseStatus": "status"}  # fmt: skip
        n: Counter[tuple[Any, ...]] = Counter()
        for t in range(since // STEP * STEP, until, STEP):
            for i, e in enumerate(self.events(v["zone"], t)):
                minute = t + i % 10 * 60
                if since <= minute < until:
                    when = datetime.fromtimestamp(minute, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                    n[tuple(when if d == "datetimeMinute" else e[mapping[d]] for d in dims)] += 1
        groups = [{"count": k, "dimensions": dict(zip(dims, g, strict=True))} for g, k in n.most_common(v["limit"])]
        return _zones({"httpRequestsAdaptiveGroups": groups})


def _zones(z: dict[str, Any]) -> dict[str, Any]:
    return {"data": {"viewer": {"zones": [z]}}, "errors": None}
