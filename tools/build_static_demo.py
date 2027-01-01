"""Builds docs/demo/index.html: the console of the SOC server with its API replaced by one in the browser.

The sample data is not written by hand as API answers: this fills a throwaway database through the same code the
server uses, asks the real API, and, for every alert, runs each decision that can be taken on it and keeps what
changes. tools/demo_mock.js only replays those states, so the demo cannot tell a different story from the server.

    python tools/build_static_demo.py            # writes docs/demo/index.html
    python tools/build_static_demo.py out.html   # or somewhere else

The result depends only on the sources: clock and identifiers are fixed, so two builds give the same bytes.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import secrets
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]

from demo_briefs import BRIEFS, ROLES, Review, short
from demo_briefs import review as answer_of

from oaw import engine, pages, waf
from oaw.api import Api, ApiRequest
from oaw.auth import Auth
from oaw.brief import engine_brief, restored, summary, written_by_engine
from oaw.clients.cloudflare import PHASE
from oaw.config import load
from oaw.inventory import Inventory, write_secret
from oaw.llm import PROVIDERS
from oaw.messages import coded, msg, reread
from oaw.model import Rule
from oaw.review import Agent, Panel, restored_panel, waiting
from oaw.service import Core
from oaw.store import APPROVED, PENDING, Store
from oaw.waf import CONDITIONS, REGISTRY, blocks, is_visible
from oaw.watcher import LiveConfig

OUTPUT = ROOT / "docs" / "demo" / "index.html"
NONCE = "oawdemo"
EPOCH = 1_768_471_200  # 2026-01-15 10:00 UTC; the page moves every date to the present when it opens
HOUR, DAY = 3600, 86400
LANGUAGES = ("en", "es")
PASSWORD = "not-a-real-password-demo"
CSP = (
    "default-src 'none'; script-src 'nonce-{n}'; style-src 'nonce-{n}'; img-src data:; font-src data:; "
    "connect-src 'none'; base-uri 'none'; form-action 'none'"
)


class Script:
    """Stands in for the connection of one agent: it answers what demo_briefs.py says, and no model is asked."""

    def __init__(self, role: str, answer: dict[str, Any]):
        self.name, provider, self.model = ROLES[role]
        self.provider, self.answer = PROVIDERS[provider], answer

    def ask(self, *_: Any) -> str:
        return json.dumps(self.answer, ensure_ascii=False)


def reviewed(
    alert: dict[str, Any], reviews: dict[str, Review], brief: list[dict[str, Any]] | None, language: int
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The brief and the panel of an alert as the server makes them, from the answers written for the demo."""
    scripts = {role: Script(role, answer_of(r, language)) for role, r in reviews.items()}
    if brief:
        scripts["writer"] = Script("writer", brief[language])
    panel = Panel({}, {}, {})
    panel.agents = {role: Agent(role, x, x.model) for role, x in scripts.items()}  # type: ignore[arg-type]
    name = LANGUAGES[language]
    facts, labels = summary(alert["data"], alert["rule"])
    written, opinion = panel.run(
        facts, alert["data"], engine_brief(facts, alert["data"], alert["decision"], name), name
    )
    writer = opinion["writer"]
    removed = sum(x["sentences_removed"] for x in (written, *opinion["reviewers"]))
    if removed or written["fields_from_engine"] or (writer and writer["state"] != "answered"):
        raise RuntimeError(f"figures of the demo that are not in its data: {written['headline']} {writer}")
    for r in opinion["reviewers"]:
        r["latency_ms"] = reviews[r["role"]][3]
    if writer:
        writer["latency_ms"] = 5200
    return restored(written, labels), restored_panel(opinion, labels, name)


class Clock:
    now = float(EPOCH)


@contextmanager
def fixed_world() -> Iterator[None]:
    """The same clock and the same random identifiers on every build."""
    real = time.time, secrets.token_hex, secrets.token_urlsafe
    counter = itertools.count(1)

    def token_hex(size: int | None = None) -> str:
        return hashlib.sha256(f"demo-{next(counter)}".encode()).hexdigest()[: 2 * (size or 32)]

    class Fixed(datetime):
        """A rule carries the date it was written, and that does not go through time.time."""

        @classmethod
        def now(cls, tz: Any = None) -> Fixed:
            return cls.fromtimestamp(Clock.now, tz)

    time.time = lambda: Clock.now
    waf.datetime = Fixed  # type: ignore[misc]
    secrets.token_hex = token_hex
    secrets.token_urlsafe = lambda size=None: token_hex(size or 32)
    try:
        yield
    finally:
        time.time, secrets.token_hex, secrets.token_urlsafe = real
        waf.datetime = datetime  # type: ignore[misc]


@contextmanager
def fake_waf() -> Iterator[None]:
    """Creating and withdrawing a rule without any Cloudflare: only the bookkeeping is wanted."""

    class Fake:
        def apply_rule(self, zone: str, ref: str, *_: Any) -> dict[str, str]:
            return {"zone": zone, "ruleset": "d" * 32, "id": "e" * 32, "ref": ref}

        def withdraw(self, where: Any) -> None:
            return None

    real = Core.applier
    Core.applier = lambda self, waf, secret_env="": Fake()  # type: ignore[method-assign,assignment,return-value]
    try:
        yield
    finally:
        Core.applier = real  # type: ignore[method-assign]


class Watcher:
    """What the API asks of the watcher."""

    def __init__(self) -> None:
        self.notes: dict[str, str] = {}
        self.errors: dict[str, str] = {}
        self.loading: set[str] = set()

    def alive(self) -> bool:
        return True


# --- the sample inventory -------------------------------------------------------

CLIENTS = (
    ("northwind", "Northwind Retail", "soc@northwind.example"),
    ("harbor", "Harbor Travel", "security@harbor.example"),
    ("meridian", "Meridian Health", "it@meridian.example"),
    ("quarry", "Quarry Media", "ops@quarry.example"),
)
CONNECTIONS = {
    "northwind": (("cf", "cloudflare", {}),),
    "harbor": (("siem", "splunk", {"url": "https://siem.harbor.example:8089"}),),
    "meridian": (("logs", "opensearch", {"url": "https://logs.meridian.example:9200", "user": "reader"}),),
    "quarry": (("siem", "splunk", {"url": "https://siem.quarry.example:8089"}),),
}
PATHS = ["/login", "/api/", "/checkout", "/search", "/static/", "/account"]
SENSITIVE = ["/login", "/checkout", "/api/auth"]
ZONES = {"northwind.example": "4f6a9c1e2b7d48a0b3c5d9e1f2a4b6c8"}
ACCOUNT = "123456789012"


def services() -> list[tuple[str, str, dict[str, Any]]]:
    zone = ZONES["northwind.example"]

    def cloudflare(domain: str, **more: Any) -> dict[str, Any]:
        return {
            "connection": "cf", "waf": "cloudflare", "domain": domain, "zone": zone,
            "target": {"zone_name": "northwind.example"}, **more,
        }  # fmt: skip

    def siem(tenant: str, waf: str, domain: str, target: dict[str, str]) -> dict[str, Any]:
        connection, kind, _ = CONNECTIONS[tenant][0]
        if kind == "splunk":
            source: dict[str, Any] = {"template": "normalized", "query": f"search index=waf host={domain}"}
        else:
            source = {"template": "normalized", "index": "waf-*", "filter": {"term": {"host.keyword": domain}}}
        return {"connection": connection, "waf": waf, "domain": domain, "source": source, "target": target}

    akamai = {
        "security_config": "Quarry Production",
        "config_id": "90017",
        "security_policy": "qry1_204817",
        "contract": "C-DEMO-7QJ4",
    }
    return [
        ("northwind", "shop", cloudflare("shop.northwind.example", waf_options={"action": "log"}, allow_apply=True)),
        ("northwind", "api", cloudflare("api.northwind.example", waf_options={"action": "managed_challenge"},
                                        allow_apply=True)),
        ("northwind", "blog", cloudflare("blog.northwind.example", waf_options={"action": "log"})),
        ("harbor", "www", siem("harbor", "aws", "www.harbor.example", {
            "account_id": ACCOUNT, "web_acl": "harbor-public", "scope": "CLOUDFRONT", "region": "us-east-1",
            "arn": f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/harbor-public/0f4c2a9e-1b7d-4c55-9a31-6d2e8b41c7aa",
        })),
        ("harbor", "booking", siem("harbor", "imperva", "booking.harbor.example",
                                   {"site_id": "4820175", "site_name": "booking.harbor.example"})),
        ("harbor", "app", siem("harbor", "f5_xc", "app.harbor.example",
                               {"tenant": "harbor", "namespace": "production", "load_balancer": "app-lb",
                                "service_policy": "app-policy"})),
        ("meridian", "portal", siem("meridian", "azure_fd", "portal.meridian.example",
                                    {"subscription": "meridian-production", "resource_group": "rg-meridian-edge",
                                     "policy": "MeridianPortalPolicy"})),
        ("meridian", "patients", siem("meridian", "azure_appgw", "patients.meridian.example",
                                      {"subscription": "meridian-production", "resource_group": "rg-meridian-edge",
                                       "policy": "MeridianPatientsPolicy", "gateway": "agw-patients"})),
        ("meridian", "api", siem("meridian", "gcp_armor", "api.meridian.example",
                                 {"project": "meridian-clinical", "policy_name": "api-edge", "scope": "global"})),
        ("quarry", "news", siem("quarry", "akamai", "news.quarry.example", akamai)),
        ("quarry", "video", siem("quarry", "fastly", "video.quarry.example", {"workspace_id": "Qm7vXkdemoVideo3u54r"})),
        ("quarry", "tickets", siem("quarry", "f5_bigip", "tickets.quarry.example", {"partition": "Tickets"})),
    ]  # fmt: skip


CONFIG_OF = {f"{tenant}/{sid}": config for tenant, sid, config in services()}
WAF_OF = {name: config["waf"] for name, config in CONFIG_OF.items()}


def fits(service: str, conditions: dict[str, Any]) -> dict[str, Any]:
    """Of these conditions, the ones that the WAF of the service can express."""
    return {k: v for k, v in conditions.items() if k in CONDITIONS[WAF_OF[service]]}


# the walk approves as a person who has seen the shared network, where there is one
CONFIRMED = {"approve": {"confirm_shared_network": True}, "apply": {"confirm_shared_network": True}}
USERS = (
    ("admin", "admin", []),
    ("ana", "analyst", ["northwind", "harbor", "meridian"]),
    ("marc", "analyst", ["quarry", "harbor"]),
    ("lucia", "read-only", ["northwind", "quarry"]),
)
ROLE_USER = {"admin": "admin", "analyst": "ana", "read-only": "lucia"}


# --- the sample alerts ----------------------------------------------------------

NETWORKS = {
    64500: "Example Hosting", 64501: "Example Cloud", 64502: "Example Mobile", 64503: "Example Transit",
    65540: "Example VPS", 65541: "Example Broadband",
}  # fmt: skip


def shift(field: str, value: str | int, before: float, now: float) -> dict[str, Any]:
    return {"field": field, "value": value, "before": before, "now": now, "effect": round((now - before) * 3, 2)}


def _default_shifts(rule: Rule | None, asn: int, ua: str, path: str, requests: int, coverage: float) -> list[Any]:
    """Which part moved most differs from alert to alert: a queue where every row says the same teaches nothing."""
    fields = [("asn", asn, 0.004), ("ua", ua, 0.012), ("path", path, 0.031)]
    fields = [f for f in fields if not rule or f[0] in rule.as_dict()]
    lead = (asn + requests // 100) % len(fields)
    out = []
    for i, (field, value, before) in enumerate(fields[lead:] + fields[:lead]):
        now = coverage * (0.9 - 0.2 * i) - (requests % 70) / 1000
        out.append(shift(field, value, round(before * (1 + requests % 9), 3), round(max(now, 0.12), 3)))
    return out


def alert_data(
    rule: Rule | None, asn: int, ua: str, path: str, requests: int, *, coverage: float, collateral: float,
    signals: tuple[str, ...], reason: str = "", jumps: tuple[tuple[str, str | int, float, float], ...] = (),
) -> dict[str, Any]:  # fmt: skip
    matches = int(requests * coverage)
    all_signals = ("errors", "many_paths", "probing", "sensitive_path", "no_static_assets")
    ips = 6 + asn % 90
    data = {
        # what moved is what the rule is made of
        "shifts": [shift(*j) for j in jumps] or _default_shifts(rule, asn, ua, path, requests, coverage),
        "signals": {k: k in signals for k in all_signals},
        "measurements": {
            "requests": requests,
            "clients": ips,
            "pct_4xx": 62.0 if "errors" in signals else 7.0,
            "pct_static": 0.4,
            "pct_probing": 41.0 if "probing" in signals else 0.6,
            "distinct_paths": int(requests * 0.7),
            **({"sensitive_path": path} if "sensitive_path" in signals else {}),
        },
        "focus": rule.as_dict() if rule else {"asn": asn},
        "coverage": coverage if rule else 0.0,
        "matches": matches if rule else 0,
        "collateral": collateral if rule else 0.0,
        "collateral_upper": round(collateral * 1.6 + 0.0003, 5) if rule else 0.0,
        **coded("reason", reason),
        "context": {
            "asns": [{"asn": asn, "name": NETWORKS.get(asn, ""), "crawler": False, "requests": int(requests * 0.86)}],
            "uas": [{"ua": ua, "requests": int(requests * 0.81)}],
            "sample_paths": [path, f"{path.rstrip('/')}/session", f"{path.rstrip('/')}/verify"],
            "statuses": [{"status": 401, "requests": int(requests * 0.6)}, {"status": 200, "requests": requests // 9}],
            "ips": ips,
            "first_seen": None,
        },
    }
    return data


class Demo:
    def __init__(self, folder: Path):
        path = folder / "oaw.toml"
        path.write_text(
            f'mode = "soc"\ndatabase = {json.dumps(str(folder / "oaw.db"))}\n\n'
            '[cloudflare]\nsecret_env = "OAW_SECRET_DEMO_GLOBAL"\nallow_apply = true\n\n'
            '[permissions."northwind/api"]\nallow_visitor_impact = true\n',
            encoding="utf-8",
        )
        self.configuration = LiveConfig(path, load(path, {}))
        self.db: Store = self.configuration.open_one()
        self.watcher = Watcher()
        self.api = Api(self.configuration, self.watcher)  # type: ignore[arg-type]
        self.tokens: dict[str, str] = {}
        self.alerts: list[str] = []
        self.spanish: dict[str, dict[str, Any]] = {}  # what changes in an alert if the client reads Spanish

    def at(self, hours_ago: float) -> int:
        Clock.now = EPOCH - hours_ago * HOUR
        return int(Clock.now)

    def inventory(self) -> None:
        self.at(24 * 40)
        inv = Inventory(self.db, "admin", self.configuration.base.permissions)
        for cid, name, contact in CLIENTS:
            inv.add_tenant(cid, name, contact=contact, use_llm=cid != "meridian")
            for connection, kind, data in CONNECTIONS[cid]:
                variable = inv.add_connection(cid, connection, kind, data, with_secret=True)
                write_secret(self.configuration.secrets_file, variable, "demo-token-that-opens-nothing")
        for tenant, sid, config in services():
            inv.add_service(tenant, sid, {**config, "paths": PATHS, "sensitive_paths": SENSITIVE})
        auth = Auth(self.db, "admin")
        for name, role, tenants in USERS:
            auth.add_user(name, PASSWORD, role, tenants)
        auth.add_profile("Night shift", "analyst", [cid for cid, _, _ in CLIENTS][:2])

    def sign_in(self) -> None:
        """A session for each account, used to ask the API as that person."""
        auth = Auth(self.db)
        for name, role, _ in USERS:
            self.at(2 if role != "read-only" else 26)
            assert auth.log_in(name, PASSWORD)  # noqa: S101 - leaves the date of last access
            Clock.now = EPOCH
            token = auth.log_in(name, PASSWORD)
            assert token  # noqa: S101
            self.tokens[name] = token

    def history(self) -> None:
        """Seven days of analysed windows per service, so that each one shows as watched."""
        for tenant, sid, _ in services():
            name = f"{tenant}/{sid}"
            learning, stale = name == "quarry/tickets", name == "meridian/patients"
            last = EPOCH // 600 * 600 - 1200 - (6 * HOUR if stale else 0)
            count = 40 if learning else 7 * DAY // 600
            with self.db.transaction():
                self.db.db.executemany(
                    "INSERT INTO windows (service,start,total,decision,grouping,e5xx,mitigated,volume)"
                    " VALUES (?,?,?,'no_alert','',0,0,0)",
                    [(name, last - i * 600, 900) for i in range(count)],
                )
        self.watcher.loading.add("quarry/tickets")
        self.watcher.errors["meridian/patients"] = msg("remote_unreachable", name="OpenSearch")

    def add(
        self, service: str, hours_ago: float, *, rule: dict[str, Any] | None = None, priority: int = 2,
        decision: str = "", data: dict[str, Any] | None = None, asn: int = 64500, ua: str = "python-requests/",
        path: str = "/login", requests: int = 4200, coverage: float = 0.91, collateral: float = 0.0004,
        signals: tuple[str, ...] = ("errors", "sensitive_path"), reason: str = "", campaign: str = "",
        times: int = 1, extra: dict[str, Any] | None = None,
        jumps: tuple[tuple[str, str | int, float, float], ...] = (), brief: str = "",
        said: tuple[str, str, str] | None = None,
    ) -> str:  # fmt: skip
        created = self.at(hours_ago)
        compiled = Rule.of(fits(service, rule)) if rule else None
        decision = decision or (engine.ALERT_WITH_RULE if compiled else engine.ALERT_WITHOUT_RULE)
        if data is None:
            data = alert_data(
                compiled, asn, ua, path, requests, coverage=coverage, collateral=collateral, signals=signals,
                reason=reason, jumps=jumps,
            )  # fmt: skip
        config = CONFIG_OF[service]
        product, options = config["waf"], config.get("waf_options", {})
        action = "block" if blocks(product, options) else "challenge" if is_visible(product, options) else "log"
        extra = extra or {}
        data |= extra | {"facts": {
            "window_minutes": 10, "history_days": 7, "action": action, "expiry_hours": 24,
            "known_actor_present": "actors" in extra, "deployment_window": data["reason_code"] == "deployment_in_progress",
            "volume_only": decision == engine.VOLUME_ALERT, "similar_on_other_services": 1 if campaign else 0,
        }}  # fmt: skip
        alert = {"data": data, "rule": compiled, "decision": decision}
        texts, reviews = BRIEFS[brief] if brief else (None, short(*said) if said else None)
        window = created // 600 * 600 - 600
        with self.db.transaction():
            pid = self.db.create_proposal(
                service, window, decision, f"sig-{len(self.alerts)}", compiled, data,
                tenant=service.partition("/")[0], priority=priority, campaign=campaign,
                brief=written_by_engine(alert, "en"), panel=waiting(created + 150) if reviews else None,
            )  # fmt: skip
            for _ in range(times - 1):
                self.db.seen_again(pid, created // 600 * 600)
        self.alerts.append(pid)
        if reviews:
            Clock.now += 40
            written, opinion = reviewed(alert, reviews, texts, 0)
            self.spanish[pid] = dict(zip(("brief", "panel"), reviewed(alert, reviews, texts, 1), strict=True))
            why = reread(opinion["derivation"][0])
            told = msg("history_panel_against" if opinion["advises_against"] else "history_panel", why=why)
            self.db.save_review(pid, written, opinion, priority, told)
        else:
            self.spanish[pid] = {"brief": written_by_engine(alert, "es")}
        self.spanish[pid]["headline"] = self.spanish[pid]["brief"]["headline"]
        return pid

    def resolve(self, pid: str, action: str, hours_ago: float, person: str, reason: str, ticket: str = "") -> None:
        self.at(hours_ago)
        self.core().resolve(pid, action, person, reason, ticket=ticket)

    def core(self) -> Core:
        return self.api._core(ApiRequest(self.db, "127.0.0.1"))

    def alerts_of_the_demo(self) -> None:
        stuffing = {"asn": 64500, "ua": "python-requests/", "path": "/login"}
        first = self.add(
            "northwind/shop",
            0.4,
            rule=stuffing,
            priority=1,
            brief="stuffing",
            times=3,
            campaign="c1",
            # what the engine measured besides the rule it proposes, and the level it recommends
            extra={
                "rule_options": [
                    {
                        "rule": stuffing,
                        "kind": "proposed",
                        "coverage_pct": 91.0,
                        "collateral_pct_max": 0.094,
                        "past_traffic_matched_pct": 0.04,
                    },
                    {
                        "rule": {**stuffing, "method": "POST"},
                        "kind": "narrower",
                        "coverage_pct": 88.0,
                        "collateral_pct_max": 0.031,
                        "past_traffic_matched_pct": 0.0,
                    },
                    {
                        "rule": {"asn": 64500, "ua": "python-requests/"},
                        "kind": "wider",
                        "coverage_pct": 96.0,
                        "collateral_pct_max": 0.42,
                        "past_traffic_matched_pct": 0.21,
                    },
                ],
                "advice": {"level": "challenge", "reasons": ["weak_signals", "sensitive_path"]},
            },
            jumps=(
                ("asn", 64500, 0.002, 0.58),
                ("ua", "python-requests/", 0.011, 0.57),
                ("path", "/login", 0.031, 0.64),
            ),
        )
        self.add("northwind/api", 0.7, rule={"asn": 64501, "path": "/api/"}, priority=1, path="/api/auth",
                 asn=64501, ua="Go-http-client/", campaign="c1", coverage=0.78, collateral=0.0021, requests=11800,
                 jumps=(("path", "/api/", 0.34, 0.83), ("asn", 64501, 0.061, 0.47)), brief="api")  # fmt: skip
        volume = {
            "shifts": [], "signals": {}, "measurements": {"requests": 18400, "clients": 2950, "pct_4xx": 0.05},
            "coverage": 0.0, "matches": 0, "collateral": 0.0, "collateral_upper": 0.0,
            **coded("reason", msg("volume_requests_path", path="/checkout", factor="7.4")),
            "volume": {"type": "requests", "path": "/checkout", "now": 9100, "median": 1230, "factor": 7.4},
        }  # fmt: skip
        self.add("northwind/shop", 1.6, decision=engine.VOLUME_ALERT, data=volume, priority=1, brief="checkout")
        failures = {
            "shifts": [], "signals": {}, "measurements": {"requests": 2300, "clients": 410, "pct_4xx": 71.0},
            "coverage": 0.0, "matches": 0, "collateral": 0.0, "collateral_upper": 0.0,
            **coded("reason", msg("volume_errors_path", path="/api/auth", factor="12.6")),
            "volume": {"type": "errors", "path": "/api/auth", "now": 1630, "median": 129, "factor": 12.6},
        }  # fmt: skip
        self.add(
            "harbor/booking", 11.5, decision=engine.VOLUME_ALERT, data=failures, priority=1, times=5, brief="failures"
        )
        self.add("northwind/blog", 3.2, rule={"asn": 64503, "ua": "Scrapy/"}, priority=3, asn=64503, ua="Scrapy/",
                 path="/search", signals=("many_paths", "no_static_assets"), coverage=0.66, collateral=0.0,
                 requests=1900, jumps=(("ua", "Scrapy/", 0.0, 0.31), ("path", "/search", 0.09, 0.42)), brief="scraper")  # fmt: skip
        self.add("harbor/booking", 0.9, rule={"asn": 65540, "method": "POST", "path": "/api/"}, priority=1,
                 asn=65540, ua="curl/", path="/api/", requests=7600, coverage=0.97, collateral=0.0008,
                 jumps=(("method", "POST", 0.12, 0.86), ("asn", 65540, 0.0, 0.74), ("path", "/api/", 0.41, 0.89),
                        ("ua", "curl/", 0.004, 0.72)), brief="booking")  # fmt: skip
        self.add("harbor/www", 2.5, rule={"asn": 64502, "ua": "HeadlessChrome/"}, priority=2, asn=64502,
                 ua="HeadlessChrome/", path="/search", signals=("many_paths", "probing"), coverage=0.54,
                 collateral=0.0046, requests=980,
                 jumps=(("ua", "HeadlessChrome/", 0.038, 0.29), ("asn", 64502, 0.21, 0.44)), brief="headless")  # fmt: skip
        self.add("harbor/app", 5.1, priority=2, asn=65541, ua="Chrome/", path="/account",
                 reason=msg("no_safe_combination"), brief="account")  # fmt: skip
        self.add("meridian/portal", 1.2, rule={"asn": 64501, "ua": "aiohttp/"}, priority=1, asn=64501,
                 ua="aiohttp/", requests=3100, coverage=0.99, collateral=0.0,
                 jumps=(("ua", "aiohttp/", 0.0, 0.81), ("asn", 64501, 0.012, 0.83)))  # fmt: skip
        self.add("meridian/api", 4.0, priority=2, asn=64503, ua="okhttp/", path="/api/",
                 signals=(), reason=msg("not_hostile"))  # fmt: skip
        self.add("meridian/patients", 7.5, rule={"asn": 65540, "ua": "libwww-perl/", "path": "/login"}, priority=2,
                 asn=65540, ua="libwww-perl/",
                 jumps=(("ua", "libwww-perl/", 0.084, 0.637), ("path", "/login", 0.031, 0.58)))  # fmt: skip
        self.add("quarry/news", 0.2, rule={"asn": 64500, "ua": "Wget/"}, priority=2, asn=64500, ua="Wget/",
                 path="/search", signals=("many_paths", "no_static_assets"), coverage=0.71, requests=2650,
                 collateral=0.0013, jumps=(("ua", "Wget/", 0.001, 0.36),), brief="download")  # fmt: skip
        known = {"actors": [{"note": "Uptime monitoring of the provider", "requests": 640}]}
        self.add("quarry/video", 6.3, priority=3, asn=65541, ua="Go-http-client/", path="/api/",
                 reason=msg("would_touch_known_actor"), extra=known, brief="crawler")  # fmt: skip

        # approved, the rule still to be put in by hand
        pid = self.add("harbor/booking", 9, rule={"asn": 64503, "path": "/checkout"}, priority=1, asn=64503,
                       ua="curl/", path="/checkout", coverage=0.83, collateral=0.0017, requests=5200,
                       jumps=(("path", "/checkout", 0.04, 0.68), ("asn", 64503, 0.008, 0.59)))  # fmt: skip
        self.resolve(pid, "approve", 8.4, "marc", "Card testing on the checkout", "INC-2041")
        # applied by hand in each of the other products
        for service, hours, rule, who in (
            ("meridian/portal", 14, {"asn": 65540, "ua": "Go-http-client/"}, "ana"),
            ("quarry/news", 12, {"asn": 64502, "ua": "python-httpx/"}, "marc"),
        ):
            pid = self.add(service, hours, rule=rule, priority=2, asn=int(rule["asn"]), ua=str(rule["ua"]),
                           coverage=round(0.58 + hours / 40, 2), requests=hours * 310)  # fmt: skip
            self.resolve(pid, "approve", hours - 0.5, who, "Confirmed with the client")
            self.resolve(pid, "mark_applied", hours - 0.7, who, "Added in the console of the product")
        # created in Cloudflare by OAW and live
        pid = self.add("northwind/shop", 5.8, rule={"asn": 65541, "ua": "curl/"}, priority=1, asn=65541, ua="curl/",
                       coverage=0.86, requests=6100, collateral=0.0006)  # fmt: skip
        self.resolve(pid, "apply", 5.5, "ana", "Stuffing against the login, clean history for this network")
        # the term is over and the rule is still there: somebody has to take it out
        pid = self.add("quarry/video", 30, rule={"asn": 64503, "ua": "Scrapy/", "path": "/search"}, priority=2,
                       asn=64503, ua="Scrapy/", path="/search", coverage=0.64, requests=1450)  # fmt: skip
        self.resolve(pid, "approve", 29, "marc", "Scraping of the catalogue", "SOC-318")
        self.resolve(pid, "mark_applied", 28.8, "marc", "Added in the console of the product")
        self.at(2.9)
        self.db.db.execute("UPDATE proposals SET expires=? WHERE id=?", (int(Clock.now), pid))
        self.db.expire_approved(int(Clock.now))
        # expired without ever being put in
        pid = self.add("harbor/app", 52, rule={"asn": 64501, "ua": "axios/"}, priority=3, asn=64501, ua="axios/")
        self.resolve(pid, "approve", 50, "ana", "Low volume, watch it")
        self.at(25)
        self.db.db.execute("UPDATE proposals SET expires=? WHERE id=?", (int(Clock.now), pid))
        self.db.expire_approved(int(Clock.now))
        # closed by a person
        closed = (
            ("northwind/api", 27, "legitimate", "ana", "The nightly stock synchronisation of a partner"),
            ("harbor/www", 33, "reject", "marc", "Campaign of the marketing team, not an attack"),
            ("meridian/api", 46, "handled_elsewhere", "ana", "Blocked at the firewall by the client"),
            ("quarry/news", 55, "legitimate", "marc", "Search engine verification by the client"),
            ("northwind/blog", 70, "handled_elsewhere", "admin", "Ticket with the hosting provider"),
            ("harbor/booking", 96, "reject", "ana", "Too broad: it would have touched the call centre"),
        )
        opinions = (  # nobody asks a model about Meridian
            ("attack", "benign", "attack"), ("benign", "benign", "attack"), None, ("benign", "benign", "unsure"),
            ("attack", "attack", "attack"), ("attack", "benign", "unsure"),
        )  # fmt: skip
        for i, (service, hours, action, who, reason) in enumerate(closed):
            no_path = "path" not in CONDITIONS[WAF_OF[service]]
            second = {"ua": "Scrapy/"} if no_path else {"path": "/search"}
            pid = self.add(service, hours, rule={"asn": 64500 + i % 4, **second}, priority=1 + i % 3,
                           asn=64500 + i % 4, path="/search", ua=second.get("ua", "python-requests/"),
                           coverage=(0.93, 0.57, 0.81, 0.69, 0.98, 0.52)[i], requests=(3900, 1100, 8700, 760, 2400, 5600)[i],
                           collateral=(0.0002, 0.0041, 0.0, 0.0009, 0.0015, 0.0048)[i], said=opinions[i])  # fmt: skip
            self.resolve(pid, action, hours - 0.3 - i * 0.2, who, reason)
        # one more without a rule because of a release
        self.add("quarry/tickets", 2.2, priority=2, asn=64502, ua="Java/", path="/api/",
                 reason=msg("deployment_in_progress"), brief="release")  # fmt: skip

        self.at(0.3)
        self.db.assign(first, "ana", "ana")
        self.db.add_note(first, "ana", "Called Northwind: they have no integration on that network.")
        self.db.assign(self.alerts[4], "marc", "marc")
        self.at(20)
        until = int(Clock.now) + 90 * DAY
        self.db.add_actor("quarry/video", 65541, "Go-http-client/", "Uptime monitoring of the provider", until, "marc")
        self.db.open_deployment("quarry/tickets", int(Clock.now), EPOCH + 3 * HOUR, "marc", "New ticketing release")
        for tenant, sid, ok in (("northwind", "cf", True), ("harbor", "siem", True), ("meridian", "logs", False),
                                ("quarry", "siem", None)):  # fmt: skip
            self.at(1.5)
            self.api._record_check(self.db, tenant, sid, ok)
        Clock.now = EPOCH

    # --- asking the real API ----------------------------------------------------

    def ask(self, path: str, query: dict[str, Any] | None = None, *, user: str = "admin", body: Any = None) -> Any:
        p = ApiRequest(self.db, "127.0.0.1", token=self.tokens[user], body=body)
        method = "GET" if body is None else "POST"
        r = self.api.dispatch(method, "/api/" + path, urlencode(query or {}), p)
        if r.status_code != 200:
            raise RuntimeError(f"{method} {path}: {r.status_code} {r.data}")
        return r.data

    @contextmanager
    def undone(self) -> Iterator[None]:
        self.db.db.execute("SAVEPOINT demo")
        try:
            yield
        finally:
            self.db.db.execute("ROLLBACK TO demo")
            self.db.db.execute("RELEASE demo")

    @staticmethod
    def actions(x: dict[str, Any]) -> list[str]:
        """The same buttons the console offers on that alert."""
        out = []
        if x["rule"] and x["can_apply"]:
            out.append("apply")
        if x["rule"] and x["status"] == PENDING:
            out.append("approve")
        out += [a for a in ("mark_applied", "mark_withdrawn", "withdraw") if x["can_" + a]]
        if x["status"] in (PENDING, APPROVED):
            out += ["legitimate", "handled_elsewhere"]
        return out

    def states(self, pid: str) -> dict[str, Any]:
        """Every state the alert can reach from the console: what the API answers in it and where each button leads.

        Only what differs from the first state is stored. Notes, history and assignee are the business of the page.
        """
        skip = {"notes", "history", "assignee", "assignable"}
        first = self.ask(f"proposals/{pid}")
        states: list[dict[str, Any]] = [{"set": {}, "next": {}}]
        seen = {self.signature(first): 0}
        reason = "demo"

        def walk(index: int, path: tuple[str, ...], current: dict[str, Any]) -> None:
            for action in self.actions(current):
                steps = (*path, action)
                with self.undone():
                    Clock.now = EPOCH
                    for step in steps:
                        body = {"action": step, "reason": reason, **CONFIRMED.get(step, {})}
                        self.ask(f"proposals/{pid}/decide", body=body)
                    after = self.ask(f"proposals/{pid}")
                    entry = {k: after["history"][-1][k] for k in ("action", "reason", "reason_code", "reason_params")}
                added = after["history"][len(first["history"]) :]
                key = self.signature(after)
                new = key not in seen
                if new:
                    seen[key] = len(states)
                    changed = {k: v for k, v in after.items() if k not in skip and first[k] != v}
                    states.append({"set": changed, "next": {}})
                lines = [
                    {k: h[k] for k in ("action", "reason", "reason_code", "reason_params")}
                    for h in added[len(path) and self.history_length(pid, path, first) :]
                ] or [entry]
                states[index]["next"][action] = {"to": seen[key], "history": lines}
                if new:
                    walk(seen[key], steps, after)

        walk(0, (), first)
        return {"data": first, "states": states, "previews": self.previews(pid, first)}

    def previews(self, pid: str, first: dict[str, Any]) -> dict[str, Any]:
        """What the server answers for each rule and action that can be chosen on the alert, by "rule/action"."""
        offered = first["choices"]
        rules = [x["index"] for x in offered["alternatives"] if x["selectable"]]
        actions = [x["name"] for x in offered["actions"] if x["selectable"]]
        if not offered["open"] or len(rules) * len(actions) < 2:
            return {}
        return {
            f"{i}/{a}": self.ask(f"proposals/{pid}/preview", {"alternative": i, "waf_action": a})
            for i in rules
            for a in actions
        }

    def history_length(self, pid: str, path: tuple[str, ...], first: dict[str, Any]) -> int:
        """How many lines the history gains by going through ``path``."""
        with self.undone():
            Clock.now = EPOCH
            for step in path:
                self.ask(f"proposals/{pid}/decide", body={"action": step, "reason": "demo", **CONFIRMED.get(step, {})})
            return len(self.ask(f"proposals/{pid}")["history"]) - len(first["history"])

    @staticmethod
    def signature(x: dict[str, Any]) -> str:
        keys = ("status", "applied", "manual", "unconfirmed", "withdrawal_pending", "can_apply")
        return json.dumps([x[k] for k in keys])

    def collect(self) -> dict[str, Any]:
        Clock.now = EPOCH
        tenants = self.ask("tenants")["tenants"]
        ids = [c["id"] for c in tenants]
        names = [s["name"] for c in tenants for s in c["services"]]
        alerts = {pid: self.states(pid) for pid in self.alerts}
        if broken := [a["data"]["service"] for a in alerts.values() if a["data"]["rule_error"]]:
            raise RuntimeError(f"sample rules that their WAF cannot express: {broken}")
        Clock.now = EPOCH
        sources: dict[str, dict[str, Any]] = {}
        templates = self.ask("templates")
        for t in templates["templates"]:
            for kind in ("splunk", "xsiam", "opensearch"):
                q = {"type": kind, "template": t["id"], "index": "DEMOINDEX", "domain": "demo-domain.example"}
                p = ApiRequest(self.db, "127.0.0.1", token=self.tokens["admin"])
                r = self.api.dispatch("GET", "/api/query", urlencode(q), p)
                if r.status_code == 200:
                    sources[f"{kind}|{t['id']}"] = r.data
        targets = {
            k: {
                "fields": [
                    {"key": f.key, "pattern": f.pattern, "choices": list(f.choices), "optional": f.optional}
                    for f in w.target
                ],
                "one_of": {need: list(keys) for need, keys in w.one_of.items()},
            }
            for k, w in REGISTRY.items()
        }
        return {
            "epoch": EPOCH,
            "role_user": ROLE_USER,
            "sessions": {role: self.ask("session", user=user) for role, user in ROLE_USER.items()},
            "tenants": tenants,
            "connections": {c: self.ask(f"tenants/{c}/connections")["connections"] for c in ids},
            "actors": {n: self.ask(service_path(n) + "/actors") for n in names},
            "deployments": {n: self.ask(service_path(n) + "/deployments")["deployments"] for n in names},
            "alerts": alerts,
            "spanish": self.spanish,
            "users": self.ask("users")["users"],
            "profiles": self.ask("profiles")["profiles"],
            "admin_audit": self.ask("audit", {"per_page": 200})["administration"],
            "templates": templates,
            "queries": sources,
            "targets": targets,
            "phase": PHASE,
        }


def service_path(name: str) -> str:
    tenant, _, sid = name.partition("/")
    return f"tenants/{tenant}/services/{sid}"


def sample_data() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as folder, fixed_world(), fake_waf():
        demo = Demo(Path(folder))
        try:
            demo.inventory()
            demo.history()
            demo.alerts_of_the_demo()
            demo.sign_in()
            return demo.collect()
        finally:
            demo.db.close()


SUMMARY = "Open Autonomous WAF: the open-source Autonomous WAF for any WAF and any SIEM, with a human in the loop."
# what a link to the demo says about itself; no address and no image, the page loads and names nothing outside
ABOUT = (
    f'<meta name="description" content="{SUMMARY}">\n'
    '<meta property="og:type" content="website">\n'
    '<meta property="og:title" content="Open Autonomous WAF: static demo">\n'
    f'<meta property="og:description" content="{SUMMARY}">'
)


def page(data: dict[str, Any]) -> str:
    html = pages.page("soc")
    # the demo says what it is in its own words: the ones of the console are taken out
    html = re.sub(r'<meta (name="description"|property="og:)[^\n]*\n', "", html)
    mock = (ROOT / "tools" / "demo_mock.js").read_text(encoding="utf-8")
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    encoded = encoded.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    script = f'<script nonce="NONCE">\n"use strict";\nconst DEMO_DATA = {encoded};\n{mock}</script>\n'
    start = html.index("<script nonce=")
    html = html[:start] + script + html[start:]
    policy = CSP.format(n=NONCE)
    head = f'<head>\n<meta http-equiv="Content-Security-Policy" content="{policy}">\n<link rel="icon" href="data:,">\n{ABOUT}'
    html = html.replace("<head>", head, 1)
    return html.replace('nonce="NONCE"', f'nonce="{NONCE}"')


def build(output: Path = OUTPUT, when: Callable[[], dict[str, Any]] = sample_data) -> int:
    text = page(when())
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8", newline="\n")
    return len(text.encode("utf-8"))


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else OUTPUT
    size = build(target)
    print(f"{target}: {size / 1024:.0f} KiB (data of {datetime.fromtimestamp(EPOCH, UTC):%Y-%m-%d}, moved to today)")
