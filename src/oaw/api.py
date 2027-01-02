"""The SOC mode API: what can be asked for, who can, and what is answered.

Nothing that leaves from here carries secrets or system paths.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import os
import re
import ssl
import threading
import time
import traceback
from collections import deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, NamedTuple
from urllib.parse import parse_qs, unquote

from oaw import choices, feeds, intel, queries, templates, wizard
from oaw.appliers import APPLIERS, Applier
from oaw.auth import (
    ROLES,
    SESSION_TTL,
    TOKEN_DAYS,
    TOKEN_SCOPES,
    USERNAME,
    ApiToken,
    Auth,
    Profile,
    SecondFactorDelayed,
    SecondFactorNeeded,
    SecondFactorWrong,
    User,
)
from oaw.brief import brief_for, rule_summary
from oaw.clients.cloudflare import ZONE_RE
from oaw.config import AGENT_ROLES, MAX_ACTORS, Config, Service, validate_actor
from oaw.deploy import filled as target_text
from oaw.errors import (
    ConfigError,
    ExternalServiceError,
    ForbiddenError,
    NotFoundError,
    OAWError,
    SourceError,
    log_detail,
    public_message,
)
from oaw.http import addresses, check_destination, validate_url
from oaw.inventory import (
    CHANNELS,
    IDENT,
    KINDS,
    MAIL_SERVER_SECRET,
    MODEL_PREFIX,
    WITH_SECRET,
    Inventory,
    ModelSettings,
    mail_server,
    restore_secrets,
    save_mail_server,
    secret_name,
    write_secret,
)
from oaw.llm import PROVIDERS, ModelConnection, connection_url
from oaw.locks import Locks
from oaw.mail import NAME_RE, check_server
from oaw.messages import coded, error_body, item, msg
from oaw.model import Normalizer
from oaw.notifications import (
    CHANNEL_SECRETS,
    DEFAULT_EVENTS,
    EVENTS,
    LIFECYCLE_EVENTS,
    SIGNAL_LABELS,
    channel_key,
    create_channels,
    send_test,
)
from oaw.review import REVIEWED_NEEDED, is_running, median_latency, panel_of, tally, weights
from oaw.secrets_cleanup import prune_secrets
from oaw.service import CLOSED_BY_PERSON, DECISION_LOCKS, PROPOSAL_ACTIONS, UNKNOWN_RULE, Core
from oaw.sources import capabilities, f5_xc
from oaw.store import APPROVED, DAY, EXPIRED, PENDING, SORT_ORDERS, STATUSES, Store
from oaw.waf import REGISTRY, action_of
from oaw.watcher import LiveConfig, Watcher

log = logging.getLogger("oaw")

PROPOSAL_ID = re.compile(r"[0-9a-f]{8}")
CA_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
MAX_REASON, MAX_PAGE_SIZE = 500, 500
PER_PAGE = 100
MAX_NOTES = 200  # per alert
CHANNEL_TESTS_PER_MINUTE = 6
# what a client's channel gets when it does not choose: the server's notices are never for a client
TENANT_EVENTS = tuple(e for e in DEFAULT_EVENTS if e != "notice")
_REMOTE_INPUT = ("url", "signature", "ca", "allow_http")
_CHANNEL_INPUT = {
    "teams": _REMOTE_INPUT, "slack": _REMOTE_INPUT,
    "webhook": (*_REMOTE_INPUT, "auth_header", "auth_user", "auth_secret"),
    "email": ("host", "port", "tls", "allow_plain", "user", "password", "from", "to", "ca",
              "name", "cc", "bcc", "reply_to", "from_name", "subject", "body", "html"),
}  # fmt: skip
_MAIL_ROUTE = ("host", "from", "from_name", "reply_to", "to", "cc", "bcc")  # changing any is written in the audit
_MAIL_TEXTS = ("subject", "body", "html")
STUCK_AFTER = 900  # seconds unable to deliver a notification after which it is a problem
MAX_REPORT = 20_000  # rows
# changing any of this changes to whom or how the secret is delivered
DESTINATION_KEYS = (
    "url", "allow_http", "ca", "user", "key_id", "key_type", "login_url", "tenant_id", "client_id", "access_key_id",
)  # fmt: skip
_NUMBERS = {
    "wait": ("Maximum wait per response", 1, 600),
    "max_wait": ("Maximum wait per query", 1, 3600),
    "pause": ("Pause between requests", 0, 60),
    "page": ("Number of results per page", 1, 10_000),
}
# what each incoming value is called in the form; internal names do not appear in messages
_FIELD_LABELS = {
    "user": "User", "password": "Password", "name": "Name", "contact": "Contact",
    "type": "Connection type", "reason": "Reason", "text": "Note", "current": "Current password",
    "new": "New password", "role": "Role", "data": "Connection data", "secret": "Secret",
    "url": "Address", "signature": "Signing key", "active": "Active or removed state",
    "use_llm": "Use of the AI model", "notifications": "Notification channels", "config": "Configuration",
    "tenants": "Client list", "unlock": "Unlock", "allow_http": "Unencrypted connection",
    "mode": "Download mode", "waf_action": "WAF action", "confirm_shared_network": "Confirmation of the shared network",
}  # fmt: skip
# which kind of connection each role takes, in the order of AGENT_ROLES
MODEL_PRESETS = {
    "hosted": ("hosted", "other_hosted", "hosted", "other_hosted"),  # two different ones, if there are
    "all_local": ("local", "local", "local", "local"),
    "mixed": ("local", "hosted", "local", "hosted"),
    "single": ("any", "any", "any", "any"),
}
SERVER = "*"  # in place of the client, for what belongs to the server: no client can be called that
FREE_ATTEMPTS, ATTEMPT_WINDOW = 5, 15 * 60
DOWNLOADS_PER_HOUR, REPORTS_PER_HOUR = 60, 20
REFUSALS_PER_HOUR = 30  # audited per address: beyond that only the log
ANONYMOUS_AUDIT_PER_HOUR = 600  # failed logins and tokens audited in all: nobody has to prove anything to cause one
HEALTH_TTL = 5.0  # seconds the figures behind the health are reused for whoever asks without a session
OVERVIEW_TTL = 10.0  # seconds an overview is reused while nothing has been written in between
MAX_ACTOR_DAYS = 180
MAX_EPOCH = 4_102_444_800  # year 2100
MAX_ADDRESS_ATTEMPTS = 30  # from here on, logins from that address go one at a time
TURN_WAIT = 20
BAD_CREDENTIALS = msg("bad_credentials")
TOKEN_ATTEMPTS = "(api token)"  # in place of the user when counting failed tokens: no user can be called that
TOKEN_REQUESTS_PER_MINUTE = 300
# what silences alerts lasts less when a token sets it: a stolen one must not blind a service for half a year
TOKEN_ACTOR_DAYS, TOKEN_DEPLOYMENT_HOURS = 30, 24
TOKEN_ID = re.compile(r"[0-9a-f]{12}")


class Rejection(OAWError):
    """A request that is not served, with its HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _source(ip: str) -> str:
    """What an address counts as when slowing down guesses. Whoever has one IPv6 address has its whole /64, and
    with it a new address for every try, so those count as one. An IPv4 address inside IPv6 is the IPv4 one."""
    try:
        address = ipaddress.ip_address(ip.partition("%")[0])
    except ValueError:
        return ip
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return f"{ipaddress.ip_network(f'{address}/64', strict=False).network_address}/64"


class LoginAttempts:
    """Slows down whoever guesses passwords, kept in memory and per address (a /64 in IPv6) and user.

    After a few failures each further try has to wait twice as long as the one before. Nothing is locked:
    from an address that has not failed, the right password always gets in, so nobody can shut a person out
    by failing on purpose. An address that piles up many failures has its logins checked one at a time, which
    bounds what it can try and the cost it can cause.
    """

    def __init__(self) -> None:
        self._failures: dict[tuple[str, str], tuple[int, float]] = {}  # how many and when the last one was
        self._running: dict[tuple[str, str], int] = {}
        self._changed = threading.Condition()
        self._turns = Locks()

    def _recent(self, key: tuple[str, str], now: float) -> tuple[int, float]:
        """Failures that still count, and until when the next try has to wait."""
        count, last = self._failures.get(key, (0, 0.0))
        if count and now - last > ATTEMPT_WINDOW:
            del self._failures[key]
            count = 0
        delay = min(ATTEMPT_WINDOW, 2 ** min(20, count - FREE_ATTEMPTS + 1)) if count >= FREE_ATTEMPTS else 0
        return count, last + delay

    def _from_address(self, ip: str) -> int:
        now = time.monotonic()
        with self._changed:
            return sum(self._recent(k, now)[0] for k in [k for k in self._failures if k[0] == ip])

    def delayed(self) -> dict[str, int]:
        """Users with some address that has to wait now, and until when (epoch seconds)."""
        now, out = time.monotonic(), dict[str, int]()
        with self._changed:
            for key in list(self._failures):
                until = self._recent(key, now)[1]
                if until > now:
                    out[key[1]] = max(out.get(key[1], 0), int(time.time() + until - now) + 1)
        return out

    def forget(self, user: str) -> None:
        with self._changed:
            for key in [k for k in self._failures if k[1] == user]:
                del self._failures[key]

    @contextmanager
    def turn(self, ip: str, user: str) -> Iterator[Callable[[], None]]:
        """Wraps the check of a password. What it yields is called if the password was wrong."""
        ip = _source(ip)
        key = ip, user[:64]
        limit = time.monotonic() + TURN_WAIT
        with self._changed:
            if len(self._failures) > 10_000:
                now = time.monotonic()
                for k in list(self._failures):
                    self._recent(k, now)
            # those being checked may end up failing: wait and see, do not reject
            while True:
                now = time.monotonic()
                count, until = self._recent(key, now)
                if until > now:
                    raise Rejection(429, msg("too_many_attempts"))
                if count + self._running.get(key, 0) < FREE_ATTEMPTS or not self._running.get(key, 0):
                    break
                if not self._changed.wait(max(0, limit - now)):
                    raise Rejection(503, msg("too_many_logins"))
            self._running[key] = self._running.get(key, 0) + 1

        def failure() -> None:
            with self._changed:
                self._failures[key] = self._failures.get(key, (0, 0.0))[0] + 1, time.monotonic()

        try:
            if self._from_address(ip) >= MAX_ADDRESS_ATTEMPTS:
                with self._turns.holding(ip):
                    yield failure
            else:
                yield failure
        finally:
            with self._changed:
                self._running[key] -= 1
                if not self._running[key]:
                    del self._running[key]
                self._changed.notify_all()


class Quota:
    """So many of something per key in the last hour. ``fold`` says what a key counts as: an address counts as
    its /64, or every try would come from a new one. ``overall`` is a ceiling for all keys together, for what
    can be caused without a session. Keys nobody has used for an hour are forgotten."""

    def __init__(self, maximum: int, *, fold: Callable[[str], str] | None = None, overall: int = 0):
        self.maximum, self.overall, self._fold = maximum, overall, fold
        self._used, self._guard = dict[str, list[float]](), threading.Lock()
        self._all, self._swept, self._warned = deque[float](), time.monotonic(), float("-inf")

    def __len__(self) -> int:
        return len(self._used)

    def take(self, user: str) -> bool:
        now, key = time.monotonic(), self._fold(user) if self._fold else user
        with self._guard:
            if now - self._swept > 60:
                self._swept = now
                self._used = {k: v for k, v in self._used.items() if v[-1] > now - 3600}
            marks = [t for t in self._used.get(key, []) if t > now - 3600]
            while self._all and self._all[0] <= now - 3600:
                self._all.popleft()
            full = bool(self.overall) and len(self._all) >= self.overall
            if full and now - self._warned > 3600:
                self._warned = now
                log.warning("more than %d refusals audited in an hour: until it calms down, only the log", self.overall)
            if full or len(marks) >= self.maximum:
                if marks:
                    self._used[key] = marks
                else:
                    self._used.pop(key, None)
                return False
            if self.overall:
                self._all.append(now)
            self._used[key] = [*marks, now]
            return True


class Rate:
    """So many of something per key in each minute, in fixed windows: cheap enough to ask on every request."""

    def __init__(self, maximum: int):
        self.maximum, self._window, self._used, self._guard = maximum, 0, dict[str, int](), threading.Lock()

    def take(self, key: str) -> bool:
        window = int(time.monotonic() // 60)
        with self._guard:
            if window != self._window:
                self._window, self._used = window, {}
            self._used[key] = self._used.get(key, 0) + 1
            return self._used[key] <= self.maximum


class Route(NamedTuple):
    """``token`` says what an API token needs to call it: "" (the default) means no token ever can, "read" any
    token, "decide" one created to decide. On top of that the token can only do what its owner could."""

    method: str
    pattern: re.Pattern[str]
    permission: str  # "public", "session" or "admin"
    func: Callable[[ApiRequest], Any]
    token: str = ""


@dataclass
class ApiRequest:
    db: Store
    ip: str
    parts: tuple[str, ...] = ()
    query: dict[str, str] = field(default_factory=dict)
    body: dict[str, Any] = field(default_factory=dict)
    token: str = ""  # of the session, from the cookie
    bearer: str = ""  # an API token, from the Authorization header: then there is no session
    checked: bool = False  # the API token has been looked up: once per request
    who: User | None = None
    background: bool = False  # the page requests it by itself: it does not keep the session alive
    language: str = ""  # the one the page is in; empty if whoever asks does not say

    @property
    def user(self) -> User:
        if self.who is None:
            raise Rejection(401, msg("login_required"))
        return self.who


@dataclass
class ApiResponse:
    data: Any
    status_code: int = 200
    cookie: str | None = None  # "" deletes it
    kind: str = "application/json"  # otherwise, "data" is the text that is sent
    headers: dict[str, str] = field(default_factory=dict)


# --- reading what comes in ----------------------------------------------------------


def _only(body: Mapping[str, Any], *allowed_ones: str) -> None:
    if set(body) - set(allowed_ones):
        raise Rejection(422, msg("config_unknown_data"))


def _text(body: Mapping[str, Any], key: str, maximum: int = 200, *, default_value: str | None = None) -> str:
    v = body.get(key, default_value)
    if not isinstance(v, str) or len(v) > maximum:
        raise Rejection(422, msg("field_text_length", field=_FIELD_LABELS.get(key, "The value"), maximum=maximum))
    return v


def _optional(body: Mapping[str, Any], key: str, kind: type) -> Any:
    v = body.get(key)
    if v is not None and not isinstance(v, kind):
        names = {
            bool: "field_expects_boolean",
            str: "field_expects_text",
            list: "field_expects_list",
            dict: "field_expects_object",
        }
        raise Rejection(422, msg(names[kind], field=_FIELD_LABELS.get(key, "The value")))
    return v


def _ident(value: Any, what: str) -> str:
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise Rejection(422, msg("identifier_not_valid", what=what))
    return value


def _path_ident(value: str, pattern: re.Pattern[str] = IDENT) -> str:
    """What arrives in the address is validated before use; if it does not match, it does not exist."""
    v = unquote(value)
    if not pattern.fullmatch(v):
        raise Rejection(404, msg("not_found"))
    return v


def _event_reason(x: Mapping[str, Any]) -> dict[str, Any]:
    """The reason of an audit entry with the code stored with it, the ticket if one was given, what was chosen
    when approving and the id of the API token it was done with, if it was not a person in the console."""
    detail = json.loads(x["detail"] or "{}")
    chose = detail.get("choice") or {}
    return {**coded("reason", x["reason"], detail.get("code", ""), detail.get("params")),
            "ticket": detail.get("ticket", ""), "token": detail.get("token", ""),
            "choice": {k: chose[k] for k in ("kind", "action", "shared_network") if k in chose} or None}  # fmt: skip


WAF_ACTION = re.compile(r"[A-Za-z_]{1,40}")  # the name of an action, as the products write them


def _as_pct(x: Any) -> float | None:
    return round(100 * float(x), 3) if isinstance(x, int | float) and not isinstance(x, bool) else None


def _ticket(entries: list[dict[str, Any]]) -> str:
    tickets = (json.loads(x["detail"] or "{}").get("ticket") for x in entries)
    return next((t for t in tickets if t), "")


def _since_param(query: Mapping[str, str]) -> int | None:
    since = _int_param(query, "since")
    if since is not None and since > MAX_EPOCH:
        raise Rejection(400, msg("since_out_of_range"))
    return since


def _int_param(query: Mapping[str, str], key: str) -> int | None:
    if key not in query:
        return None
    v = query[key]
    if not v.isascii() or not v.isdigit() or len(v) > 12:
        filters = {"priority": "The priority filter", "since": "The date filter"}
        raise Rejection(400, msg("filter_number", filter=filters.get(key, "The filter")))
    return int(v)


def _waf_label(waf: str) -> str:
    return str(wizard.WAFS.get(waf, {}).get("name", waf))


def _cell(value: Any) -> str:
    """A spreadsheet runs as a formula whatever starts like this: a quote is put in front."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _iso(t: int | None) -> str:
    return "" if t is None else datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Api:
    def __init__(self, configuration: LiveConfig, watcher: Watcher, *, demo_url: str = ""):
        self.live_cfg, self.watcher, self.demo_url = configuration, watcher, demo_url
        self.attempts = LoginAttempts()
        self.downloads, self.reports = Quota(DOWNLOADS_PER_HOUR), Quota(REPORTS_PER_HOUR)
        # failed logins and tokens: anybody can cause them, so besides the limit per address there is one for all
        self.refusals = Quota(REFUSALS_PER_HOUR, fold=_source, overall=ANONYMOUS_AUDIT_PER_HOUR)
        self.denials = Quota(
            REFUSALS_PER_HOUR, fold=_source
        )  # of somebody with a session: the ceiling above is not theirs
        self._summaries = threading.Lock()
        self._health_facts: tuple[float, Config, dict[str, Any]] | None = None
        self._overviews: dict[frozenset[str] | None, tuple[tuple[int, int], float, dict[str, dict[str, Any]]]] = {}
        self.token_rate = Rate(TOKEN_REQUESTS_PER_MINUTE)
        self.test_rate = Rate(CHANNEL_TESTS_PER_MINUTE)  # each one makes this server call out: per user
        self.code_refusals = Quota(REFUSALS_PER_HOUR)  # per user: many addresses must not hide them
        self.paths: list[Route] = []
        self._register()

    def wait_for_decisions(self, seconds: float = 30) -> None:
        """On stopping: a decision halfway may be creating a rule in the WAF."""
        DECISION_LOCKS.wait(seconds)

    def _register(self) -> None:
        s, p = r"([^/]+)", r"/api/proposals/([^/]+)"
        c = rf"/api/tenants/{s}"
        v = rf"{c}/services/{s}"
        # the last column is what an API token needs to call the route: see ``Route``. Empty unless there is a
        # reason: nothing about passwords, second factors, tokens or administration is ever given one
        for method, pattern, permission, func, token in (
            ("POST", "/api/login", "public", self.login, ""),
            ("GET", "/api/health", "public", self.health, ""),
            ("POST", "/api/logout", "session", self.logout, ""),
            ("GET", "/api/session", "session", self.session, "read"),
            ("POST", "/api/my-password", "session", self.my_password, ""),
            ("POST", "/api/my-totp/begin", "session", self.my_totp_begin, ""),
            ("POST", "/api/my-totp/confirm", "session", self.my_totp_confirm, ""),
            ("POST", "/api/my-totp/disable", "session", self.my_totp_disable, ""),
            ("GET", "/api/my-tokens", "session", self.my_tokens, ""),
            ("POST", "/api/my-tokens", "session", self.create_my_token, ""),
            ("POST", f"/api/my-tokens/{s}/revoke", "session", self.revoke_my_token, ""),
            ("GET", "/api/queue", "session", self.proposal_queue, "read"),
            ("GET", p, "session", self.proposal, "read"),
            ("GET", f"{p}/preview", "session", self.preview, "read"),
            ("POST", f"{p}/decide", "session", self.decide, "decide"),
            ("POST", f"{p}/assign", "session", self.assign, "decide"),
            ("POST", f"{p}/note", "session", self.note, "decide"),
            ("POST", f"{p}/known-actor", "session", self.known, "decide"),
            ("POST", f"{p}/download", "session", self.download, ""),
            ("GET", f"{v}/actors", "session", self.actors, "read"),
            ("POST", f"{v}/actors", "session", self.add_actor, "decide"),
            ("POST", f"{v}/actors/{s}/remove", "session", self.remove_actor, "decide"),
            ("GET", f"{v}/deployments", "session", self.deployments, "read"),
            ("POST", f"{v}/deployments", "session", self.open_deployment, "decide"),
            ("POST", f"{v}/deployments/{s}/end", "session", self.close_deployment, "decide"),
            ("GET", "/api/overview", "session", self.overview, "read"),
            ("GET", "/api/metrics", "session", self.metrics, "read"),
            ("GET", "/api/report", "session", self.report, "read"),
            ("GET", "/api/templates", "session", self.templates, ""),
            ("GET", "/api/query", "session", self.query, ""),
            ("GET", "/api/tenants", "session", self.tenants, "read"),
            ("GET", "/api/audit", "session", self.audit, "read"),
            ("POST", "/api/tenants", "admin", self.add_tenant, ""),
            ("POST", c, "admin", self.update_tenant, ""),
            ("GET", f"{c}/connections", "admin", self.connections, ""),
            ("POST", f"{c}/connections", "admin", self.add_connection, ""),
            ("POST", f"{c}/connections/{s}", "admin", self.update_connection, ""),
            ("POST", f"{c}/connections/{s}/test", "admin", self.test_run, ""),
            ("POST", f"{c}/notifications/{s}/test", "admin", self.test_channel, ""),
            ("GET", f"{c}/intel", "admin", self.intel, ""),
            ("POST", f"{c}/intel/{s}", "admin", self.set_intel, ""),
            ("POST", f"{c}/intel/{s}/remove", "admin", self.remove_intel, ""),
            ("POST", f"{c}/intel/{s}/test", "admin", self.test_intel, ""),
            ("POST", f"{c}/connections/{s}/sites", "admin", self.sites, ""),
            ("POST", f"{c}/zones", "admin", self.zones, ""),
            ("POST", f"{c}/services", "admin", self.add_service, ""),
            ("POST", f"{c}/services/{s}", "admin", self.update_service, ""),
            ("POST", f"{c}/services/{s}/history", "admin", self.reload_history, ""),
            ("GET", "/api/feeds", "admin", self.feeds, ""),
            ("POST", "/api/feeds", "admin", self.set_feeds, ""),
            ("POST", "/api/feeds/update", "admin", self.update_feeds, ""),
            ("GET", "/api/mail-server", "admin", self.mail_server, ""),
            ("POST", "/api/mail-server", "admin", self.set_mail_server, ""),
            ("POST", "/api/mail-server/remove", "admin", self.remove_mail_server, ""),
            ("POST", "/api/mail-server/test", "admin", self.test_mail_server, ""),
            ("GET", "/api/models", "admin", self.models, ""),
            ("GET", "/api/models/agents", "admin", self.agents, ""),
            ("POST", "/api/models/agents", "admin", self.assign_agents, ""),
            ("POST", "/api/models/connections", "admin", self.add_model_connection, ""),
            ("POST", f"/api/models/connections/{s}", "admin", self.update_model_connection, ""),
            ("POST", f"/api/models/connections/{s}/remove", "admin", self.remove_model_connection, ""),
            ("POST", f"/api/models/connections/{s}/test", "admin", self.test_model_connection, ""),
            ("GET", f"/api/models/connections/{s}/models", "admin", self.list_models, ""),
            ("GET", "/api/profiles", "admin", self.profiles, ""),
            ("POST", "/api/profiles", "admin", self.add_profile, ""),
            ("POST", f"/api/profiles/{s}", "admin", self.update_profile, ""),
            ("POST", f"/api/profiles/{s}/remove", "admin", self.remove_profile, ""),
            ("GET", "/api/users", "admin", self.users, ""),
            ("POST", "/api/users", "admin", self.add_user, ""),
            ("POST", f"/api/users/{s}", "admin", self.update_user, ""),
            ("GET", "/api/tokens", "admin", self.tokens, ""),
            ("POST", f"/api/tokens/{s}/revoke", "admin", self.revoke_token, ""),
        ):
            self.paths.append(Route(method, re.compile(pattern), permission, func, token))

    # --- dispatch ------------------------------------------------------------------

    def find(self, method: str, url_path: str) -> tuple[Route, tuple[str, ...]] | None:
        for route in self.paths:
            if route.method == method and (hit_match := route.pattern.fullmatch(url_path)):
                return route, hit_match.groups()
        return None

    def dispatch(self, method: str, url_path: str, query: str, p: ApiRequest) -> ApiResponse:
        path = self.find(method, url_path)
        public_route = path is not None and path[0].permission == "public"
        try:
            if not public_route:
                p.who = self.user_of(p)
                p.user  # noqa: B018 - without a session, 401 before telling whether the route exists
            if path is None:
                raise Rejection(404, msg("not_found"))
            route, p.parts = path
            if p.who and p.who.token:
                self._token_may(p.who, route)
            if route.permission == "admin" and not p.user.can("administer"):
                raise Rejection(403, msg("admin_required"))
            p.query = {k: v[-1] for k, v in parse_qs(query).items()}
            r = route.func(p)
            return r if isinstance(r, ApiResponse) else ApiResponse(r)
        except Exception as e:
            answer = self.error(e)
            if answer.status_code == 403 and p.who and self.denials.take(p.ip):
                p.db.audit_admin(p.who.name, "refused", f"session:{p.who.name}", {"ip": p.ip, "path": url_path[:200]})
            return answer

    @staticmethod
    def _token_may(u: User, route: Route) -> None:
        """The only place where it is decided which routes an API token reaches. What the owner may do there is
        decided afterwards, as for anyone, by ``User.can``."""
        if route.token not in TOKEN_SCOPES:
            raise Rejection(403, msg("token_not_allowed"))
        if route.token == "decide" and u.scope != "decide":
            raise Rejection(403, msg("token_read_only"))

    def _token_user(self, p: ApiRequest) -> User:
        """Whose token it is. A token that is unknown, expired, revoked or of a removed user gets the same answer."""
        # looked up before anything else, and only the ones that fail take a turn in the throttle: a token is 256
        # random bits behind one hash, not a password behind scrypt, so making the good ones wait buys nothing and
        # would let whoever shares their address (a NAT, a hosted n8n, their own expired predecessor) shut them out
        u = Auth(p.db).token_user(p.bearer, p.ip)
        if u is None:
            with self.attempts.turn(p.ip, TOKEN_ATTEMPTS) as failure:  # 429 while this address has to wait
                failure()
            log.warning("API token not valid from %s", p.ip)  # never the token, nor a piece of it
            if self.refusals.take(p.ip):
                p.db.audit_admin("oaw", "token_failed", f"session:{TOKEN_ATTEMPTS}", {"ip": p.ip})
            raise Rejection(401, msg("token_not_valid"))
        if not self.token_rate.take(u.token):
            raise Rejection(429, msg("token_rate", maximum=TOKEN_REQUESTS_PER_MINUTE))
        p.db.via_token = u.token  # from here on, what this request writes in the audit log says so
        return u

    def user_of(self, p: ApiRequest) -> User | None:
        if p.bearer:  # the cookie, if there were one, is not looked at
            if not p.checked:
                p.who, p.checked = self._token_user(p), True
            return p.who
        if not p.token:
            return None
        idle_limit = self._read(p)[0].idle_minutes
        return Auth(p.db).session(p.token, idle_limit=idle_limit, activity=not p.background)

    def error(self, e: Exception) -> ApiResponse:
        if isinstance(e, OAWError):
            status_codes = (
                (NotFoundError, 404),
                (ForbiddenError, 403),
                (SourceError, 502),
                (ExternalServiceError, 502),
            )
            status_code = (
                e.status_code
                if isinstance(e, Rejection)
                else next((c for t, c in status_codes if isinstance(e, t)), 422)
            )
            return ApiResponse(self._error_body(public_message(e)), status_code)
        where = "".join(traceback.format_tb(e.__traceback__))
        # without the exception message, which may carry a secret inside, except what "log_detail" knows is safe
        log.error("unexpected failure in the API (%s)\n%s", log_detail(e), where)
        return ApiResponse(self._error_body(msg("internal_error")), 500)

    def _error_body(self, text: str) -> dict[str, Any]:
        """``{error, code, params}``: the English text and what the interface needs to translate it."""
        x = error_body(text)
        params = {k: self.scrub(v) if isinstance(v, str) else v for k, v in x["params"].items()}
        return {**x, "error": self.scrub(x["error"]), "params": params}

    def _coded(self, name: str, text: str) -> dict[str, Any]:
        """``coded`` with the secrets and own paths removed from the text and from its parameters."""
        return self._scrubbed(name, coded(name, text))

    def _scrubbed(self, name: str, x: Mapping[str, Any]) -> dict[str, Any]:
        def clean(v: Any) -> Any:
            if isinstance(v, str):
                return self.scrub(v)
            return {k: clean(y) for k, y in v.items()} if isinstance(v, dict) else v

        return {**x, name: self.scrub(x[name]), f"{name}_params": clean(x[f"{name}_params"])}

    def scrub(self, text: str) -> str:
        """Removes secrets and own paths from a message before showing it."""
        for name, value in self.live_cfg.loaded_secrets().items():
            if len(value) >= 6 and (
                name.startswith(("OAW_SECRET_", MODEL_PREFIX)) or name in self.live_cfg.secret_names()
            ):
                text = text.replace(value, "***")
        for folder in (self.live_cfg.ca_dir, self.live_cfg.ca_dir.parent):
            text = text.replace(f"{folder}{os.sep}", "")
        return text[:500]

    def _read(self, p: ApiRequest) -> tuple[Config, dict[str, str]]:
        try:
            return self.live_cfg.read(p.db)
        except ConfigError as e:  # the message may carry system paths
            log.error("%s", e)
            raise Rejection(500, msg("configuration_unreadable")) from e

    def _core(self, p: ApiRequest, **changes: Any) -> Core:
        """A core for this request, with no model or notifications: the watcher takes care of that."""
        cfg, env = self._read(p)
        return Core(
            replace(cfg, llm=None, models={}, agents={}, notifications=[], tenant_notifications={}, **changes),
            env,
            store=p.db,
        )

    # --- session -------------------------------------------------------------------

    def login(self, p: ApiRequest) -> ApiResponse:
        _only(p.body, "user", "password", "code")
        name, key = _text(p.body, "user", 200), _text(p.body, "password", 2_000)
        code = str(p.body.get("code") or "")[:64]
        auth = Auth(p.db)
        # what is not shaped like a user name may be a password typed into the wrong box
        who = name if USERNAME.fullmatch(name) else "(not valid)"
        try:
            with self.attempts.turn(p.ip, name) as failure:
                try:
                    token = auth.log_in(name, key, code=code)
                except SecondFactorNeeded:
                    # the password was right: asking for the code is not a failed attempt
                    raise Rejection(401, msg("totp_required")) from None
                except SecondFactorDelayed:
                    raise Rejection(429, msg("totp_too_many")) from None
                except SecondFactorWrong:
                    failure()
                    self._code_failed(p, name, "login")
                    # whoever gets here has given the right password, and "totp_required" had already said so;
                    # a wrong password never reaches the code. Saying "user or password" only made them retype it
                    raise Rejection(401, msg("totp_code_wrong")) from None
                if token is None:
                    failure()
                    log.warning("failed login from %s, user %s", p.ip, who)
                    if self.refusals.take(p.ip):
                        p.db.audit_admin("oaw", "login_failed", f"session:{who}", {"ip": p.ip})
                    raise Rejection(401, BAD_CREDENTIALS)
        except Rejection as e:
            if e.status_code == 429 and self.refusals.take(p.ip):
                p.db.audit_admin("oaw", "login_delayed", f"session:{who}", {"ip": p.ip})
            raise
        u = auth.user(name)
        p.db.audit_admin(u.name, "login", f"session:{u.name}", f"ip={p.ip}")
        return ApiResponse({"user": u.name, "role": u.role}, cookie=token)

    def logout(self, p: ApiRequest) -> ApiResponse:
        Auth(p.db).log_out(p.token)
        p.db.audit_admin(p.user.name, "logout", f"session:{p.user.name}", f"ip={p.ip}")
        return ApiResponse({"ok": True}, cookie="")

    def session(self, p: ApiRequest) -> Any:
        u = p.user
        visible_set = u.visible_tenants()
        tenants = [c for c in Inventory(p.db).tenants() if visible_set is None or c["id"] in visible_set]
        return {
            "user": u.name, "role": u.role, "totp": Auth(p.db).has_totp(u.name), "demo": bool(self.demo_url), "session_hours": SESSION_TTL // 3600,
            "token": {"id": u.token, "scope": u.scope} if u.token else None,
            "permissions": {
                "decide": u.role in ("admin", "analyst") and (not u.token or u.scope == "decide"),
                "administer": u.can("administer"),
            },
            "tenants": [
                {k: c[k] for k in ("id", "name", "active")} | {"decide": u.can("decide", c["id"])} for c in tenants
            ],
            "wafs": {k: {"name": v["name"], "direct": v["direct"]} for k, v in wizard.WAFS.items()},
            "target_fields": {k: [{"key": f.key, "choices": list(f.choices)} for f in w.target] for k, w in REGISTRY.items()},
            "connection_types": {k: sorted(v) for k, v in KINDS.items() if k != "file"},
            "log_sources": capabilities.public(), "siem_types": list(capabilities.SIEM_TYPES),
            "api_sources": capabilities.public_api_sources(),
            "notification_types": list(CHANNELS), "template_variables": list(templates.VARIABLES), "mail_server": bool(self._read(p)[0].mail_server), "notification_events": list(TENANT_EVENTS + LIFECYCLE_EVENTS),
            "roles": list(ROLES), "signals": SIGNAL_LABELS,
        }  # fmt: skip

    def _code_failed(self, p: ApiRequest, name: str, where: str) -> None:
        """A right password with a wrong code is the sign that the password is known to someone else: it has
        its own entry in the audit log, rationed per user and not per address."""
        log.warning("wrong second factor code from %s, user %s", p.ip, name)
        if self.code_refusals.take(name):
            p.db.audit_admin("oaw", "second_factor_failed", f"user:{name}", {"ip": p.ip, "where": where})

    def _with_my_password(self, p: ApiRequest) -> Auth:
        """Turning the second factor on or off asks for the password again: an open session is not enough.
        A wrong one is 422, not 401: the session is still good and the page has to stay where it is."""
        current, name = _text(p.body, "password", 2_000), p.user.name
        auth = Auth(p.db, name)
        with self.attempts.turn(p.ip, name) as failure:
            if auth.verify(name, current) is None:
                failure()
                raise Rejection(422, msg("current_password_wrong"))
        return auth

    def my_totp_begin(self, p: ApiRequest) -> Any:
        _only(p.body, "password")
        return self._with_my_password(p).totp_begin(p.user.name)

    def my_totp_confirm(self, p: ApiRequest) -> Any:
        _only(p.body, "code")
        with self.attempts.turn(p.ip, p.user.name) as failure:
            try:
                codes = Auth(p.db, p.user.name).totp_confirm(p.user.name, _text(p.body, "code", 64), p.token)
            except OAWError as e:
                if getattr(public_message(e), "code", "") == "totp_code_wrong":
                    failure()
                raise
        return {"recovery_codes": codes}

    def my_totp_disable(self, p: ApiRequest) -> Any:
        _only(p.body, "password", "code")
        auth, name = self._with_my_password(p), p.user.name
        with self.attempts.turn(p.ip, name) as failure:
            try:
                auth.totp_disable(name, p.token, code=str(p.body.get("code") or "")[:64])
            except SecondFactorNeeded:
                raise Rejection(422, msg("totp_required")) from None
            except SecondFactorDelayed:
                raise Rejection(429, msg("totp_too_many")) from None
            except SecondFactorWrong:
                failure()
                self._code_failed(p, name, "disable")
                raise Rejection(422, msg("totp_code_wrong")) from None
        return {"ok": True}

    # --- API tokens ------------------------------------------------------------------

    @staticmethod
    def _token_row(k: ApiToken) -> dict[str, Any]:
        """Nothing here lets anyone rebuild the token: only its hash is stored, and that does not leave either."""
        keys = ("id", "user", "name", "scope", "created", "expires", "last_used", "last_ip")
        return {**{x: getattr(k, x) for x in keys}, "state": k.state()}

    def my_tokens(self, p: ApiRequest) -> Any:
        tokens = Auth(p.db).tokens(p.user.name)
        return {"tokens": [self._token_row(k) for k in tokens], "scopes": list(TOKEN_SCOPES), "days": TOKEN_DAYS}

    def create_my_token(self, p: ApiRequest) -> Any:
        """Asks for the password again and, of whoever has a second factor, a code: a session left open, even with
        the password known, does not leave behind a token that never meets the factor again. The code goes through
        the same check and the same count per account as the one of the login."""
        _only(p.body, "password", "name", "scope", "days", "code")
        name, scope = _text(p.body, "name", 200), p.body.get("scope", "read")
        days, code = p.body.get("days", TOKEN_DAYS), str(p.body.get("code") or "")[:64]
        auth, who = self._with_my_password(p), p.user.name
        with self.attempts.turn(p.ip, who) as failure:
            try:
                k, secret = auth.create_token(who, name, scope, days, code=code)
            except SecondFactorNeeded:
                raise Rejection(422, msg("totp_required")) from None
            except SecondFactorDelayed:
                raise Rejection(429, msg("totp_too_many")) from None
            except SecondFactorWrong:
                failure()
                self._code_failed(p, who, "token")
                raise Rejection(422, msg("totp_code_wrong")) from None
        return {**self._token_row(k), "token": secret}

    def revoke_my_token(self, p: ApiRequest) -> Any:
        _only(p.body)
        Auth(p.db, p.user.name).revoke_token(_path_ident(p.parts[0], TOKEN_ID), p.user.name)
        return {"ok": True}

    def tokens(self, p: ApiRequest) -> Any:
        return {"tokens": [self._token_row(k) for k in Auth(p.db).tokens()]}

    def revoke_token(self, p: ApiRequest) -> Any:
        _only(p.body)
        Auth(p.db, p.user.name).revoke_token(_path_ident(p.parts[0], TOKEN_ID))
        return {"ok": True}

    def my_password(self, p: ApiRequest) -> Any:
        _only(p.body, "current", "new")
        current, new_value = _text(p.body, "current", 2_000), _text(p.body, "new", 2_000)
        name = p.user.name
        with self.attempts.turn(p.ip, name) as failure:
            try:
                Auth(p.db, name).change_own_password(name, current, new_value, p.token)
            except OAWError as e:
                if getattr(public_message(e), "code", "") == "current_password_wrong":
                    failure()
                raise
        return {"ok": True}

    # --- queue and proposals -------------------------------------------------------

    @staticmethod
    def _notice(db: Store, tenant: str, message: str) -> None:
        """Goes to the global channels: what quietly lowers the guard should not stay inside the console."""
        db.add_notice(tenant, item(message))

    def _visible(self, u: User, tenant: str) -> None:
        if not u.can("view", tenant):
            raise Rejection(404, msg("not_found"))

    def _tenant_filter(self, p: ApiRequest) -> tuple[str, ...] | None:
        tenant = p.query.get("tenant")
        if not tenant:
            return p.user.visible_tenants()
        self._visible(p.user, _path_ident(tenant))
        if tenant != "local":
            Inventory(p.db).tenant(tenant)
        return (tenant,)

    def _why_not_apply(self, c: Core, prop: Mapping[str, Any], u: User) -> str:
        """Why this person cannot create the rule in the WAF now; empty if they can."""
        if u.token:
            return msg("token_cannot_apply")
        if why := c.why_not_apply(prop["service"], prop):
            return why
        if is_running(prop):
            return msg("panel_still_running")
        if c.needs_second_person(prop) and (prop["status"] == PENDING or c.who(prop["id"], APPROVED) == u.name):
            return c.why_second_person(prop)
        return ""

    def _summary(
        self, c: Core, prop: Mapping[str, Any], names: Mapping[str, str], p: ApiRequest, brief: Mapping[str, Any]
    ) -> dict[str, Any]:  # fmt: skip
        u = p.user
        s = c.cfg.services.get(prop["service"])
        rule, where = prop["rule"], prop["applied"] or {}
        deployed_rule = bool(where) and not where.get("pending")
        applicable = bool(rule) and (prop["status"] == PENDING or (prop["status"] == APPROVED and not deployed_rule))
        why = self._why_not_apply(c, prop, u) if applicable else ""
        manual, decide = bool(where.get("manual")), u.can("decide", prop["tenant"])
        withdraw_due = bool(where) and prop["status"] in (EXPIRED, *CLOSED_BY_PERSON)
        error = ""
        if withdraw_due and manual:
            error = msg("manual_rule_overdue" if prop["status"] == EXPIRED else "withdraw_by_hand")
        elif withdraw_due and where.get("error"):
            error = msg("withdraw_failed")
        panel = panel_of(prop) or {}
        keys = ("id", "tenant", "service", "window_start", "created", "last_seen", "times", "decision", "status",
                  "priority", "assignee", "expires", "campaign")  # fmt: skip
        return {
            **{k: prop[k] for k in keys},
            "tenant_name": names.get(prop["tenant"], prop["tenant"]),
            "domain": (s.domain if s else "") or prop["service"].rpartition("/")[2],
            "waf": s.waf if s else None, "waf_name": _waf_label(s.waf) if s else None,
            "with_rule": rule is not None, "neutral_rule": str(rule) if rule else "",
            "headline": brief["headline"], "rule_summary": rule_summary(rule),
            "verdict": brief["verdict"], "confidence": brief["confidence"],
            "verdict_source": "panel" if panel.get("verdict") else "legacy" if brief["source"]["kind"] == "legacy" else "engine",
            "panel_state": panel.get("state"), "advises_against": bool(panel.get("advises_against")),
            "deploy_to": c.deploy_to(prop, names.get(prop["tenant"], prop["tenant"])),
            "traffic_class": (prop["data"].get("feeds") or {}).get("class"),
            "change": {
                "shift": next(iter(prop["data"].get("shifts") or []), None), "volume": prop["data"].get("volume"),
            },
            "coverage": prop["data"].get("coverage") if rule else None, "collateral_upper": prop["data"].get("collateral_upper"),
            **coded("reason", prop["data"].get("reason", ""), prop["data"].get("reason_code", ""),
                    prop["data"].get("reason_params")),
            "applied": deployed_rule, "can_apply": applicable and not why, **coded("not_applicable_reason", why),
            "unconfirmed": bool(where.get("pending")),
            "withdrawal_pending": withdraw_due,
            **coded("withdrawal_error", error), "manual": manual,
            "can_mark_applied": decide and prop["status"] == APPROVED and not where,
            "can_mark_withdrawn": decide and manual,
            # a rule OAW created and that is in force: never with an API token, which touches no WAF
            "can_withdraw": decide and not u.token and deployed_rule and not manual and prop["status"] == APPROVED,
            "also_in": c.db.same_campaign(prop, u.visible_tenants()),
        }  # fmt: skip

    @staticmethod
    def _brief(c: Core, prop: Mapping[str, Any], p: ApiRequest) -> dict[str, Any]:
        return brief_for(prop, c.language_of(prop["tenant"]), p.language)

    def _names(self, p: ApiRequest) -> dict[str, str]:
        return {c["id"]: c["name"] for c in Inventory(p.db).tenants()}

    def proposal_queue(self, p: ApiRequest) -> Any:
        tenants = self._tenant_filter(p)
        status, priority = p.query.get("status"), _int_param(p.query, "priority")
        if status and status not in STATUSES:
            raise Rejection(400, msg("filter_status", options=", ".join(STATUSES)))
        assignee, order = p.query.get("assignee"), p.query.get("order") or "priority"
        if assignee and assignee not in ("nobody", "mine"):
            raise Rejection(400, msg("filter_assignee"))
        if order not in SORT_ORDERS:
            raise Rejection(400, msg("filter_order", options=", ".join(SORT_ORDERS)))
        if priority is not None and priority not in (1, 2, 3):
            raise Rejection(400, msg("filter_priority"))
        withdraw = p.query.get("withdraw")
        if withdraw and withdraw != "manual":
            raise Rejection(400, msg("filter_status", options="manual"))
        page, per_page = self._page(p)
        total, entries = p.db.proposal_queue(
            status or None, priority, tenants, per_page, (page - 1) * per_page, order=order,
            assignee={"nobody": "", "mine": p.user.name}[assignee] if assignee else None,
            manual_overdue=bool(withdraw),
        )  # fmt: skip
        c, names = self._core(p), self._names(p)
        return {
            "total": total, "page": page, "per_page": per_page,
            "pending_count": p.db.count_pending(p.user.visible_tenants()),
            "proposals": [self._summary(c, x, names, p, self._brief(c, x, p)) for x in entries],
        }  # fmt: skip

    @staticmethod
    def _page(p: ApiRequest) -> tuple[int, int]:
        page, per_page = _int_param(p.query, "page"), _int_param(p.query, "per_page")
        if page == 0 or per_page == 0 or (per_page or 0) > MAX_PAGE_SIZE:
            raise Rejection(400, msg("page_range", maximum=MAX_PAGE_SIZE))
        return page or 1, per_page or PER_PAGE

    def _proposal(self, p: ApiRequest) -> dict[str, Any]:
        return p.db.proposal(_path_ident(p.parts[0], PROPOSAL_ID), p.user.visible_tenants())

    def _compiled(self, c: Core, prop: Mapping[str, Any]) -> dict[str, Any]:
        """The rule of the proposal in the dialect of its WAF, or why it cannot be written."""
        rule, error = None, ""
        try:
            compiled = c.compile_rule(prop)
            if compiled:
                rule = {k: getattr(compiled, k) for k in ("waf", "body", "action", "expression")}
                rule["warnings"] = [item(w) for w in compiled.warnings]
        except OAWError as e:
            error = public_message(e)
        return {"rule": rule, **self._coded("rule_error", error)}

    def _choices(self, c: Core, prop: Mapping[str, Any], u: User) -> dict[str, Any]:
        """What whoever approves may choose, each option with why it cannot be taken if so, what the engine
        recommends and the shared network the rule reaches. Works for an alert with none of it stored."""
        s = c.cfg.services.get(prop["service"])
        listed, stored = choices.options(prop), prop["data"].get("choice") or {}
        is_open = bool(listed) and s is not None and prop["status"] == PENDING and u.can("decide", prop["tenant"])

        def refused(alternative: int | None, action: str | None) -> str:
            if not is_open:
                return ""
            try:
                c.with_choice(prop, alternative, action, token=bool(u.token))
            except OAWError as e:
                return public_message(e)
            return ""

        alternatives = []
        for o in listed:
            why = refused(o.index, None) if o.index else ""
            alternatives.append({
                "index": o.index, "kind": o.kind, "rule": str(o.rule), "rule_summary": rule_summary(o.rule),
                "coverage_pct": o.coverage_pct, "collateral_pct_max": o.collateral_pct_max,
                "past_traffic_matched_pct": o.past_traffic_matched_pct,
                "selectable": is_open and not why, **coded("not_selectable_reason", why),
            })  # fmt: skip
        actions: list[dict[str, Any]] = []
        recommended = None
        advice = choices.recommendation(prop["data"])
        if s is not None and listed:
            w, default = REGISTRY[s.waf], action_of(s.waf, s.waf_options)
            for a in w.actions:
                why = refused(None, a.name)
                actions.append({
                    "name": a.name, "effect": item(msg(a.effect)), "visible": a.visible, "blocks": a.blocks,
                    "default": a.name == default, "selectable": is_open and not why,
                    **coded("not_selectable_reason", why),
                })  # fmt: skip
            if advice:
                # observe: nobody notices it; challenge: a check a person passes; block: requests are cut off
                want = {"observe": (False, False), "challenge": (True, False), "block": (True, True)}[advice["level"]]
                recommended = next((a.name for a in w.actions if (a.visible, a.blocks) == want), None)
        shared = choices.shared_network(prop)
        return {
            "open": is_open, "alternatives": alternatives, "actions": actions,
            "chosen": {
                "alternative": int(stored.get("alternative", 0)), "kind": stored.get("kind", "proposed"),
                "action": action_of(s.waf, c.options_for(prop, s)) if s is not None and listed else None,
                "shared_network_confirmed": "shared_network" in stored,
            },
            "recommendation": advice, "recommended_action": recommended,
            "shared_network": {**shared, "confirmation_required": prop["status"] == PENDING} if shared else None,
        }  # fmt: skip

    @staticmethod
    def _similar(c: Core, prop: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Earlier alerts of the same client that look like this one and how each ended: what the next decision
        can lean on. Nothing of another client is read."""
        decisions = (APPROVED, *CLOSED_BY_PERSON)
        out = []
        for x in c.db.similar_decided(prop):
            audit = c.db.audit(x["id"])
            last = next((e for e in reversed(audit) if e["action"] in decisions), None)
            s = c.cfg.services.get(x["service"])
            out.append({
                "id": x["id"], "service": x["service"], "domain": (s.domain if s else "") or x["service"].rpartition("/")[2],
                "created": x["created"], "status": x["status"], "similarity": x["similarity"], "times": x["times"],
                "rule": str(x["rule"]) if x["rule"] else "",
                "in_waf": any(e["action"] == "applied" for e in audit),
                "decision": last and {
                    "action": last["action"], "user": last["person"], "date": last["date"],
                    **{k: v[:300] if isinstance(v, str) else v for k, v in _event_reason(last).items() if k != "token"},
                },
            })  # fmt: skip
        return out

    def preview(self, p: ApiRequest) -> Any:
        """The proposal as it would be approved with one of its measured rules and an action of its WAF: the
        compiled rule, what it does to visitors and what approving it asks for. It changes nothing."""
        prop, c = self._proposal(p), self._core(p)
        alternative = _int_param(p.query, "alternative")
        action = p.query.get("waf_action")
        if action is not None and not WAF_ACTION.fullmatch(action):
            raise Rejection(400, msg("waf_action_not_valid"))
        try:
            seen = c.with_choice(prop, alternative, action, token=bool(p.user.token))
        except ForbiddenError:
            raise
        except OAWError as e:
            raise Rejection(400, public_message(e)) from e
        chosen = seen["data"].get("choice") or {}
        names = self._names(p)
        brief = self._brief(c, prop, p)
        summary = self._summary(c, seen, names, p, brief)
        shared = choices.shared_network(seen)
        written = self._brief(c, seen, p)
        return {
            "brief": written if p.user.can("administer") else _without_connection(written),
            "headline": written["headline"],
            **{k: summary[k] for k in (
                "id", "neutral_rule", "rule_summary", "deploy_to", "can_apply", "not_applicable_reason",
                "not_applicable_reason_code", "not_applicable_reason_params",
            )},
            **self._compiled(c, seen),
            "coverage_pct": chosen.get("coverage_pct") if chosen.get("rule") else _as_pct(prop["data"].get("coverage")),
            "collateral_pct_max": (
                chosen.get("collateral_pct_max") if chosen.get("rule") else _as_pct(prop["data"].get("collateral_upper"))
            ),
            "chosen": {
                "alternative": int(chosen.get("alternative", 0)), "kind": chosen.get("kind", "proposed"),
                "action": summary["deploy_to"]["action"],
            },
            "needs_second_person": c.needs_second_person(seen),
            "shared_network": {**shared, "confirmation_required": True} if shared else None,
        }  # fmt: skip

    def proposal(self, p: ApiRequest) -> Any:
        prop, c = self._proposal(p), self._core(p)
        brief = self._brief(c, prop, p)
        decide = p.user.can("decide", prop["tenant"])
        compiled = self._compiled(c, prop)
        assignable = [u.name for u in Auth(p.db).users() if u.serves(prop["tenant"])]
        return {
            **self._summary(c, prop, self._names(p), p, brief),
            "brief": brief if p.user.can("administer") else _without_connection(brief),
            "panel": panel_of(prop) if p.user.can("administer") else _panel_for_clients(panel_of(prop)),
            "history_days": (prop["data"].get("facts") or {}).get("history_days"),
            "data": prop["data"], **compiled,
            "choices": self._choices(c, prop, p.user), "similar": self._similar(c, prop),
            "needs_second_person": bool(prop["rule"]) and c.needs_second_person(prop),
            "siem_query": self._siem_query(c, prop),
            "notes": [{k: n[k] for k in ("date", "user", "text")} for n in p.db.notes(prop["id"])],
            "history": [
                {"date": x["date"], "user": x["person"], "action": x["action"], **_event_reason(x)}
                for x in p.db.audit(prop["id"])
            ],
            "can_decide": decide, "assignable": assignable if decide else [],
        }  # fmt: skip

    def _decidable(self, p: ApiRequest) -> dict[str, Any]:
        prop = self._proposal(p)
        if not p.user.can("decide", prop["tenant"]):
            raise Rejection(403, msg("read_only_tenant"))
        return prop

    def decide(self, p: ApiRequest) -> Any:
        pid = self._decidable(p)["id"]
        _only(p.body, "action", "reason", "ticket", "alternative", "waf_action", "confirm_shared_network")
        action = p.body.get("action")
        if action not in PROPOSAL_ACTIONS:
            raise Rejection(422, msg("action_not_valid", options=", ".join(PROPOSAL_ACTIONS)))
        reason = _text(p.body, "reason", MAX_REASON, default_value="")
        if action in ("reject", "legitimate", "handled_elsewhere", "withdraw") and not reason.strip():
            raise Rejection(422, msg("write_rejection_reason") if action == "reject" else msg("write_reason"))
        ticket = _text(p.body, "ticket", 100, default_value="")
        alternative, waf_action = p.body.get("alternative"), _optional(p.body, "waf_action", str)
        if alternative is not None and (type(alternative) is not int or not 0 <= alternative < choices.MAX_OPTIONS):
            raise Rejection(422, msg("alternative_not_valid", maximum=choices.MAX_OPTIONS - 1))
        if waf_action is not None and not WAF_ACTION.fullmatch(waf_action):
            raise Rejection(422, msg("waf_action_not_valid"))
        confirmed = _optional(p.body, "confirm_shared_network", bool) or False
        expires = self._core(p).decide(
            p.user, pid, action, reason, ticket=ticket, alternative=alternative, waf_action=waf_action,
            confirm_shared_network=confirmed,
        )  # fmt: skip
        now = p.db.proposal(pid)
        where = now["applied"] or {}
        return {
            "ok": True, "status": now["status"], "expires": expires,
            "applied": bool(where) and not where.get("pending"),
        }  # fmt: skip

    def assign(self, p: ApiRequest) -> Any:
        pid = self._decidable(p)["id"]
        _only(p.body, "user")
        if "user" not in p.body:
            raise Rejection(422, msg("assign_missing"))
        name = _optional(p.body, "user", str)
        tenant = p.db.proposal(pid)["tenant"]
        destination = None
        if name is not None:
            destination = next((u for u in Auth(p.db).users() if u.name == name), None)
            theirs = destination is not None and (destination.serves(tenant) or destination.name == p.user.name)
            if destination is None or not theirs or not destination.can("decide", tenant):
                raise Rejection(422, msg("assign_not_possible"))
        self._core(p).assign(p.user, pid, destination)
        return {"ok": True, "assignee": name}

    def note(self, p: ApiRequest) -> Any:
        pid = self._decidable(p)["id"]
        _only(p.body, "text")
        if len(p.db.notes(pid)) >= MAX_NOTES:
            raise Rejection(422, msg("too_many_notes", maximum=MAX_NOTES))
        self._core(p).comment(p.user, pid, _text(p.body, "text", 10_000))
        return {"ok": True}

    @staticmethod
    def _siem_query(c: Core, prop: Mapping[str, Any]) -> str:
        """To look up the traffic of the alert in the SIEM. "" if the service is gone or its source has none."""
        s = c.cfg.services.get(prop["service"])
        if s is None:
            return ""
        conditions = prop["rule"].as_dict() if prop["rule"] else {}
        if not conditions:
            context = prop["data"].get("context") or {}
            if asns := context.get("asns"):
                conditions = {"asn": asns[0]["asn"]}
            if path := (prop["data"].get("volume") or {}).get("path"):
                conditions = {"path": path}
        until = prop["last_seen"] + s.window_minutes * 60
        return queries.investigate(s.source, s.field_names, conditions, prop["window_start"], until)

    # --- known actors and deployments ----------------------------------------------

    def _service_from(self, p: ApiRequest, *, write: bool) -> str:
        """The name of the service in the address, if the requester may see it (or decide on it)."""
        tenant, sid = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        self._visible(p.user, tenant)
        Inventory(p.db).service(tenant, sid)  # 404 if it is not of that tenant
        if write and not p.user.can("decide", tenant):
            raise Rejection(403, msg("read_only_tenant"))
        return f"{tenant}/{sid}"

    def actors(self, p: ApiRequest) -> Any:
        name = self._service_from(p, write=False)
        s = self._read(p)[0].services.get(name)
        fixed_ones = [{**a, "id": None} for a in (s.actors if s else ())]
        keys = ("id", "asn", "ua", "note", "expires", "person", "created")
        added = [{k: a[k] for k in keys} for a in p.db.actors(name)]
        return {"actors": added, "from_configuration": fixed_ones}

    def _add_actor(self, p: ApiRequest, name: str) -> str:
        """Registers the actor of the body. Inside a transaction."""
        data = validate_actor({k: v for k, v in p.body.items() if v not in (None, "")})
        if data["expires"] is None or data["expires"] > time.time() + MAX_ACTOR_DAYS * DAY:
            raise Rejection(422, msg("expiry_required", days=MAX_ACTOR_DAYS))
        if p.user.token and data["expires"] > time.time() + TOKEN_ACTOR_DAYS * DAY:
            raise Rejection(422, msg("token_actor_days", days=TOKEN_ACTOR_DAYS))
        if data["expires"] <= time.time():
            raise Rejection(422, msg("expiry_in_past"))
        if len(p.db.actors(name)) >= MAX_ACTORS:
            raise Rejection(422, msg("service_too_many_actors", maximum=MAX_ACTORS))
        who = p.user.name
        ident = p.db.add_actor(name, data["asn"], data["ua"], data["note"], data["expires"], who)
        detail = {"asn": data["asn"], "ua": data["ua"], "note": data["note"], "expires": _iso(data["expires"])}
        p.db.audit_admin(who, "add", f"actor:{name}/{ident}", detail)
        notice = msg("notice_actor_added", service=name, who=data["note"], until=_iso(data["expires"]), by=who)
        self._notice(p.db, name.partition("/")[0], notice)
        return ident

    def add_actor(self, p: ApiRequest) -> Any:
        name = self._service_from(p, write=True)
        with p.db.transaction():
            ident = self._add_actor(p, name)
        return {"ok": True, "id": ident}

    def remove_actor(self, p: ApiRequest) -> Any:
        name = self._service_from(p, write=True)
        _only(p.body)
        with p.db.transaction():
            a = p.db.remove_actor(name, _path_ident(p.parts[2]))
            detail = f"asn={a['asn']}, ua={a['ua']}, note={a['note']}"
            p.db.audit_admin(p.user.name, "remove", f"actor:{name}/{a['id']}", detail)
        return {"ok": True}

    def known(self, p: ApiRequest) -> Any:
        """From an alert: writes down who it was and closes it as legitimate traffic."""
        prop = self._decidable(p)
        name, pid = prop["service"], prop["id"]
        _only(p.body, "asn", "ua", "note", "expires")
        tenant, _, sid = name.partition("/")
        Inventory(p.db).service(tenant, sid)
        with self._core(p).deciding(pid), p.db.transaction():
            self._core(p).keep_token_off_the_waf(p.user, pid, "legitimate")
            ident = self._add_actor(p, name)
            # the note is cut, not the message: a slice of a message is plain text and loses its code
            reason = msg("history_known_actor", note=str(p.body.get("note")).strip()[: MAX_REASON - 20])
            p.db.review(pid, "legitimate", p.user.name, reason)
        self._core(p).withdraw(pid)
        return {"ok": True, "id": ident, "status": p.db.proposal(pid)["status"]}

    def download(self, p: ApiRequest) -> Any:
        """The page reports that someone has taken a rule, so that it is on record."""
        prop = self._proposal(p)
        _only(p.body, "mode")
        download_mode = p.body.get("mode")
        if download_mode not in ("copy", "file"):
            raise Rejection(422, msg("download_mode"))
        if not prop["rule"]:
            raise Rejection(422, msg("alert_without_rule_to_download"))
        if not self.downloads.take(p.user.name):
            raise Rejection(429, msg("too_many_downloads"))
        p.db.audit_admin(p.user.name, "export", f"rule:{prop['service']}/{prop['id']}", {"mode": download_mode})
        return {"ok": True}

    def deployments(self, p: ApiRequest) -> Any:
        name = self._service_from(p, write=False)
        return {"deployments": p.db.deployments(name, int(time.time()))}

    def open_deployment(self, p: ApiRequest) -> Any:
        name = self._service_from(p, write=True)
        _only(p.body, "hours", "reason")
        hours, reason = p.body.get("hours", 4), _text(p.body, "reason", MAX_REASON).strip()
        if type(hours) is not int or not 1 <= hours <= 168:
            raise Rejection(422, msg("deployment_hours"))
        if p.user.token and hours > TOKEN_DEPLOYMENT_HOURS:
            raise Rejection(422, msg("token_deployment_hours", hours=TOKEN_DEPLOYMENT_HOURS))
        if not reason:
            raise Rejection(422, msg("write_reason"))
        now = int(time.time())
        with p.db.transaction():
            if p.db.in_deployment(name, now, now + 1):  # one after another would silence the service for good
                raise Rejection(422, msg("deployment_already_open"))
            p.db.open_deployment(name, now, now + hours * 3600, p.user.name, reason)
            p.db.audit_admin(p.user.name, "add", f"deployment:{name}", {"hours": hours, "reason": reason})
            notice = msg("notice_deployment", service=name, hours=hours, why=reason, by=p.user.name)
            self._notice(p.db, name.partition("/")[0], notice)
        return {"ok": True, "until": now + hours * 3600}

    def close_deployment(self, p: ApiRequest) -> Any:
        name = self._service_from(p, write=True)
        _only(p.body)
        ident = p.parts[2]
        if not ident.isascii() or not ident.isdigit() or len(ident) > 12:
            raise Rejection(404, msg("not_found"))
        with p.db.transaction():
            p.db.close_deployment(name, int(ident), int(time.time()))
            p.db.audit_admin(p.user.name, "remove", f"deployment:{name}", f"id={ident}")
        return {"ok": True}

    # --- templates, metrics and report ---------------------------------------------

    def _overview_counts(self, db: Store, visible_set: Iterable[str] | None) -> dict[str, dict[str, Any]]:
        """Every open console asks for the overview four times a minute and its cost grows with the history: the
        same answer is reused while no alert has been created and nothing written in a history, for a few seconds."""
        key = None if visible_set is None else frozenset(visible_set)
        stamp, now = db.activity_stamp(), time.monotonic()
        with self._summaries:
            hit = self._overviews.get(key)
        if hit and hit[0] == stamp and now - hit[1] < OVERVIEW_TTL:
            return hit[2]
        counts = db.overview(visible_set)
        with self._summaries:
            if len(self._overviews) >= 256:
                self._overviews.clear()
            self._overviews[key] = stamp, now, counts
        return counts

    def overview(self, p: ApiRequest) -> Any:
        """One row per client the user can see: what is waiting, what is watched and what is in a WAF."""
        cfg, _ = self._read(p)
        inv, visible_set = Inventory(p.db), p.user.visible_tenants()
        counts, out = self._overview_counts(p.db, visible_set), []
        for c in inv.tenants():
            if visible_set is not None and c["id"] not in visible_set:
                continue
            services = dict.fromkeys(("total", "watching", "error", "other"), 0)
            for row in inv.services(c["id"]):
                if not (row["active"] and c["active"]):
                    continue
                name = f"{c['id']}/{row['id']}"
                s = cfg.services.get(name)
                broken = name in cfg.errors or (s is not None and name in self.watcher.errors)
                ok = s is not None and name not in self.watcher.loading and self._lag(p.db, s)[1]
                services["total"] += 1
                services["error" if broken else "watching" if ok else "other"] += 1
            empty = {
                "pending": {"1": 0, "2": 0, "3": 0},
                "oldest_pending": None,
                "live_rules": 0,
                "last_activity": None,
            }
            out.append({
                **{k: c[k] for k in ("id", "name", "active")}, **counts.get(c["id"], empty), "services": services,
            })  # fmt: skip
        return {"tenants": out}

    def templates(self, p: ApiRequest) -> Any:
        default_value = {k: w["template"] for k, w in wizard.WAFS.items()}
        return {"templates": queries.templates(), "by_waf": default_value}

    def query(self, p: ApiRequest) -> Any:
        """The starting query for a domain: the page does not write it, it asks for it."""
        q = p.query
        return queries.query(
            q.get("type", ""), q.get("template") or "cloudflare", q.get("index", ""), q.get("domain", ""),
            domain_field=q.get("domain_field", ""), time_field=q.get("time_field", "")[:100],
        )  # fmt: skip

    def _period(self, p: ApiRequest) -> int:
        since = _since_param(p.query)
        return int(time.time()) - 30 * DAY if since is None else since

    def metrics(self, p: ApiRequest) -> Any:
        tenants, since, names = self._tenant_filter(p), self._period(p), self._names(p)
        rows: dict[str, dict[str, Any]] = {}

        def row(tenant: str) -> dict[str, Any]:
            return rows.setdefault(tenant, {
                "tenant": tenant, "name": names.get(tenant, tenant), "statuses": dict.fromkeys(STATUSES, 0),
                "seconds": [], "rules_created": 0, "rules_withdrawn": 0,
            })  # fmt: skip

        for tenant, status, n in p.db.count_statuses(tenants, since):
            row(tenant)["statuses"][status] = n
        for d in p.db.decisions(tenants, since):
            if d["decided_at"] is not None:
                row(d["tenant"])["seconds"].append(d["decided_at"] - d["created"])
        for tenant, action, n in p.db.count_rules(tenants, since):
            row(tenant)["rules_created" if action == "applied" else "rules_withdrawn"] = n

        def summarize(x: dict[str, Any]) -> dict[str, Any]:
            t = sorted(x.pop("seconds"))
            # 90th percentile by nearest rank: with few decisions it is the slowest one
            x |= {"total": sum(x["statuses"].values()), "decided": len(t),
                  "median_seconds": (t[(len(t) - 1) // 2] + t[len(t) // 2]) // 2 if t else None,
                  "p90_seconds": t[-(-9 * len(t) // 10) - 1] if t else None}  # fmt: skip
            return x

        total = {
            "statuses": {e: sum(x["statuses"][e] for x in rows.values()) for e in STATUSES},
            "seconds": [t for x in rows.values() for t in x["seconds"]],
            "rules_created": sum(x["rules_created"] for x in rows.values()),
            "rules_withdrawn": sum(x["rules_withdrawn"] for x in rows.values()),
        }
        return {
            "since": since, "tenants": [summarize(rows[k]) for k in sorted(rows)], "total": summarize(total),
            "panel": self._reviewer_metrics(p, tenants, since),
        }  # fmt: skip

    @staticmethod
    def _reviewer_metrics(p: ApiRequest, tenants: tuple[str, ...] | None, since: int) -> dict[str, Any]:
        """How each reviewer did in the period. The weight is the one it votes with today, which counts every alert."""
        reviewed, counts = tally(p.db.reviews(tenants, since))
        now = weights(*tally(p.db.reviews(tenants))) if p.query.get("tenant") else {}
        keys = ("asked", "answered", "abstained", "compared", "agreed", "unsure")
        return {
            "reviewed_alerts": reviewed, "needed": REVIEWED_NEEDED,
            "reviewers": [
                {"role": role, "model": model, **{k: x[k] for k in keys}, "median_latency_ms": median_latency(x),
                 "weight": now.get((role, model))}
                for (role, model), x in sorted(counts.items(), key=lambda kv: (AGENT_ROLES.index(kv[0][0]), kv[0][1]))
            ],
        }  # fmt: skip

    @staticmethod
    def _deploy_cells(c: Core, prop: Mapping[str, Any], names: Mapping[str, str]) -> tuple[str, ...]:
        x = c.deploy_to(prop, names.get(prop["tenant"], prop["tenant"]))
        return (
            x["client"], x["domain"], x["waf_name"], target_text(x), x["path"]["message"], x["action"],
            x["removal"]["message"],
        )  # fmt: skip

    def report(self, p: ApiRequest) -> ApiResponse:
        """CSV of the alerts of the period, with who decided and how long it took."""
        tenants, since = self._tenant_filter(p), self._period(p)
        if not self.reports.take(p.user.name):
            raise Rejection(429, msg("too_many_downloads"))
        entries = p.db.decisions(tenants, since)
        if len(entries) > MAX_REPORT:
            raise Rejection(422, msg("report_too_large", maximum=MAX_REPORT))
        output = io.StringIO()
        write = csv.writer(output)
        write.writerow((
            "id", "tenant", "service", "window_start", "created", "decision", "status", "priority", "rule", "times",
            "decided_at", "who", "reason", "seconds_to_decide", "campaign",
            "client", "domain", "waf", "target", "console_path", "initial_action", "removal", "ticket",
        ))  # fmt: skip
        c, names = self._core(p), self._names(p)
        for d in entries:
            takes = None if d["decided_at"] is None else d["decided_at"] - d["created"]
            write.writerow([_cell(x) for x in (
                d["id"], d["tenant"], d["service"], _iso(d["window_start"]), _iso(d["created"]), d["decision"],
                d["status"], d["priority"], str(d["rule"]) if d["rule"] else "", d["times"], _iso(d["decided_at"]),
                d["who"], d["decision_reason"], takes, d["campaign"],
                *self._deploy_cells(c, p.db.proposal(d["id"]), names),
                _ticket(p.db.audit(d["id"])),
            )])  # fmt: skip
        tenant = p.query.get("tenant", "")
        obj = f"report:{tenant}/" if tenant else "report:all"
        p.db.audit_admin(p.user.name, "export", obj, f"since={_iso(since)}, rows={len(entries)}")
        name = f"open-autonomous-waf-{tenant or 'all'}-{_iso(since)[:10]}.csv"
        return ApiResponse(
            output.getvalue(), kind="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'}
        )

    def audit(self, p: ApiRequest) -> Any:
        """Page 1 is the most recent; within each page, in order."""
        tenants, since = self._tenant_filter(p), _since_param(p.query) or 0
        page, per_page = self._page(p)
        offset = (page - 1) * per_page
        decisions = [
            {"id": x["id"], "proposal": x["proposal"], "tenant": x["tenant"], "service": x["service"],
             "date": x["date"], "user": x["person"], "action": x["action"], **_event_reason(x)}
            for x in p.db.decision_history(tenants, since, per_page, offset)
        ]  # fmt: skip
        admin: list[dict[str, Any]] = []
        total_admin = 0
        if p.user.can("administer"):
            cid = p.query.get("tenant", "")
            admin = p.db.admin_audit(since, cid, per_page, offset)
            total_admin = p.db.count_admin_audit(since, cid)
        return {
            "decisions": decisions, "administration": admin, "page": page, "per_page": per_page,
            "total_decisions": p.db.count_history(tenants, since), "total_administration": total_admin,
        }  # fmt: skip

    # --- health --------------------------------------------------------------------

    @staticmethod
    def _lag(db: Store, s: Service) -> tuple[int | None, bool]:
        """Seconds since the end of the last processed window, and whether that is within the normal range."""
        last = db.last_window(s.name)
        if last is None:
            return None, False
        lag = max(0, int(time.time()) - last - s.window_minutes * 60)
        return lag, lag <= (3 * s.window_minutes + s.delay_minutes) * 60

    def _health_of(self, p: ApiRequest, fresh: bool) -> dict[str, Any]:
        """What the health is made of, from the database. Without a session the last answer is reused for a
        few seconds: it is the one route anybody can call, and it must not be a way to load the server."""
        cfg, _ = self._read(p)
        with self._summaries:
            hit = self._health_facts
        if not fresh and hit and hit[1] is cfg and time.monotonic() - hit[0] < HEALTH_TTL:
            return hit[2]
        statuses = {n: self._lag(p.db, s) for n, s in cfg.services.items()}
        broken_ones = set(cfg.errors) | (set(self.watcher.errors) & set(cfg.services))
        stuck, not_withdrawn = p.db.health_counts(int(time.time()) - STUCK_AFTER)
        facts = {
            "statuses": statuses, "broken": broken_ones, "stuck": stuck, "not_withdrawn": not_withdrawn,
            "bad": broken_ones | {n for n, (_, ok) in statuses.items() if not ok},
            "names": sorted(set(cfg.services) | set(cfg.errors)),
        }  # fmt: skip
        with self._summaries:
            self._health_facts = time.monotonic(), cfg, facts
        return facts

    def health(self, p: ApiRequest) -> ApiResponse:
        """Without a console session, only ``ok`` and ``watcher``: enough for a monitor, and nothing to count from
        outside. 503 if the watcher is not there or has stopped advancing."""
        # public, so a token is not even looked at: a monitor that still sends an old Authorization header gets
        # what everyone gets, not a 401, and does not count as someone guessing tokens. The figures are for a session
        who = None if p.bearer else self.user_of(p)
        x = self._health_of(p, fresh=who is not None)
        statuses, bad, broken_ones = x["statuses"], x["bad"], x["broken"]
        alive = self.watcher.alive()
        data: dict[str, Any] = {"ok": alive and not bad and not x["stuck"] and not x["not_withdrawn"], "watcher": alive}
        if who:
            lags = [a for a, _ in statuses.values() if a is not None]
            visible_set = who.visible_tenants()
            data |= {
                "max_lag_minutes": max(lags) // 60 if lags else None,
                "services_ok": len(set(statuses) - bad), "services_with_error": len(bad),
                "stuck_notifications": x["stuck"], "rules_pending_withdrawal": x["not_withdrawn"],
                **self.watcher.progress(),
            }  # fmt: skip
            if who.can("administer"):
                data["unknown_rules"] = len(p.db.settings_like(UNKNOWN_RULE))
            data["services"] = [
                {
                    "name": n, "status": "error" if n in broken_ones else "behind" if n in bad else "ok",
                    "lag_minutes": None if n not in statuses or statuses[n][0] is None else (statuses[n][0] or 0) // 60,
                }
                for n in x["names"]
                if visible_set is None or n.partition("/")[0] in visible_set
            ]  # fmt: skip
        return ApiResponse(data, 200 if alive else 503)

    def _notification_health(
        self, db: Store, tenant: Mapping[str, Any], cfg: Config, env: Mapping[str, str], admin: bool
    ) -> Any:
        failures = {f["channel"]: f for f in db.notification_failures(tenant["id"])}
        current_channels = {channel_key("tenant", a): a for a in tenant["notifications"]}
        globals_ = {channel_key("global", a) for a in cfg.notifications or [{"type": "console"}]}
        problems = []
        for key, notification in current_channels.items():
            try:
                create_channels([notification], env, mail=cfg.mail())
            except (OAWError, OSError, ValueError) as e:
                detail = public_message(e) if isinstance(e, OAWError) else type(e).__name__
                problems.append(
                    {"type": notification["type"], "scope": "tenant", **self._coded("error", detail), "date": None}
                )
                failures.pop(key, None)
        for key, f in failures.items():
            scope, kind, _ = key.split(":", 2)
            if key not in (current_channels if scope == "tenant" else globals_):
                continue  # that channel no longer exists
            shown = self._scrubbed("error", coded("error", f["error"], f.get("code", ""), f.get("params")))
            problems.append({"type": kind, "scope": scope, **shown, "date": f["date"]})
        if not admin:
            for x in problems:
                x |= coded("error", msg("notification_not_delivered"))
        return {"ok": not problems, "failures": problems}

    def _service_health(
        self, p: ApiRequest, cfg: Config, row: Mapping[str, Any], tenant: Mapping[str, Any], c: Core
    ) -> Any:
        name = f"{tenant['id']}/{row['id']}"
        s, admin = cfg.services.get(name), p.user.can("administer")
        config = row["config"]
        out: dict[str, Any] = {
            "id": row["id"], "name": name, "active": row["active"], "waf": config.get("waf"),
            "waf_name": _waf_label(str(config.get("waf"))), "domain": config.get("domain", ""),
            "connection": config.get("connection"), "status": "removed", **coded("error", ""), "last_window": None,
            "lag_minutes": None, "history_pct": 0, "can_apply": False, **coded("not_applicable_reason", ""),
            "stale_history": 0, **coded("note", self.watcher.notes.get(name, "")), **coded("origin_warning", ""),
            "warnings": [item(x) for x in s.limits] if s else [],
        }  # fmt: skip
        if admin:
            out["config"] = config
        error = cfg.errors.get(name) or (self.watcher.errors.get(name) if s else None)
        if s:
            lag, ok = self._lag(p.db, s)
            now = int(time.time())
            done_seconds = p.db.analyzed_seconds(name, now - s.baseline_days * DAY, now, s.window_minutes)
            why = c.why_not_apply(name)
            status = "ok" if ok else "no_data" if lag is None else "behind"
            if p.db.read_nothing(name):
                out["warnings"] = [*out["warnings"], item(msg("no_records"))]
            out |= {
                "status": "learning" if name in self.watcher.loading else status,
                "last_window": p.db.last_window(name),
                "lag_minutes": None if lag is None else lag // 60,
                "history_pct": min(100, round(100 * done_seconds / (s.baseline_days * DAY))),
                "can_apply": not why, **coded("not_applicable_reason", why),
                "stale_history": c.stale_history(s),
                **coded("origin_warning", c.origin_down(s, now)),
            }  # fmt: skip
        if error:
            out["status"] = "error"
            out |= self._coded("error", error if admin else msg("not_watched"))
        return out

    def tenants(self, p: ApiRequest) -> Any:
        cfg, env = self._read(p)
        inv, visible_set = Inventory(p.db), p.user.visible_tenants()
        admin, out = p.user.can("administer"), []
        core = self._core(p)  # one for the whole answer: building it costs a normalizer per service
        for c in inv.tenants():
            if visible_set is not None and c["id"] not in visible_set:
                continue
            services = [self._service_health(p, cfg, f, c, core) for f in inv.services(c["id"])]
            notifications = [self._channel_shown(a, env, admin) for a in c["notifications"]]
            health = self._notification_health(p.db, c, cfg, env, admin)
            active_items = [s for s in services if s["active"] and c["active"]]
            out.append({
                **{k: c[k] for k in ("id", "name", "contact", "active", "use_llm", "language")}, "notifications": notifications,
                "health": {"ok": health["ok"] and all(s["status"] == "ok" for s in active_items), "notifications": health["failures"]},
                "services": services,
            })  # fmt: skip
        return {"tenants": out}

    # --- secrets and certificates --------------------------------------------------

    def _ca(self, name: Any) -> str:
        """Only a file name inside ``ca/``, next to the configuration."""
        if not isinstance(name, str) or not CA_NAME.fullmatch(name) or ".." in name:
            raise Rejection(422, msg("ca_name_only"))
        path = self.live_cfg.ca_dir / name
        if not path.is_file():
            raise Rejection(422, msg("ca_missing"))
        try:
            ssl.create_default_context(cafile=str(path))
        except (OSError, ValueError) as e:
            raise Rejection(422, msg("ca_not_valid")) from e
        return str(path)

    def _store_secrets(self, cfg: Config, secret_values: Mapping[str, str]) -> None:
        server_owned = {str(cfg.cloudflare.get("secret_env", ""))}
        server_owned |= {str(m.get("secret_env", "")) for m in self.live_cfg.base.models.values()}
        server_owned |= {str(a[k]) for a in cfg.notifications for k in CHANNEL_SECRETS if a.get(k)}
        server_owned.add(str(self.live_cfg.base.mail_server.get("password_env", "")))
        for name in secret_values:
            if name in server_owned:
                raise Rejection(422, msg("secret_clashes_server"))
            if name in os.environ:
                raise Rejection(422, msg("secret_from_environment"))
        for name, value in secret_values.items():
            write_secret(self.live_cfg.secrets_file, name, value)

    @staticmethod
    def _channel_shown(a: Mapping[str, Any], env: Mapping[str, str], admin: bool) -> dict[str, Any]:
        """A channel for the console: what it is and what it asks for, never an address, a key or a password. Where
        the mail goes and how a webhook authenticates is for administrators only."""
        events = a["events"] if "events" in a else list(TENANT_EVENTS)
        out = {
            "type": a["type"], "signed": bool(a.get("signature_env")), "ca": os.path.basename(a.get("ca") or ""),
            "allow_http": bool(a.get("allow_http")), "events": [e for e in EVENTS if e in events],
            "configured": a["type"] in ("console", "email") or bool(env.get(a.get("url_env", ""))),
        }  # fmt: skip
        if a["type"] == "webhook":
            out["auth"] = "basic" if a.get("auth_user") is not None else "header" if a.get("auth_env") else "none"
            if admin and a.get("auth_env"):
                out |= {"auth_header": a.get("auth_header", "Authorization"), "auth_user": a.get("auth_user", "")}
        if a["type"] == "email":
            out |= {
                "platform": "host" not in a,  # it goes through the mail server of the platform
                "tls": a.get("tls", ""),
                "allow_plain": bool(a.get("allow_plain")),
                "has_password": bool(a.get("password_env")),
            }
            out["configured"] = not a.get("password_env") or bool(env.get(a["password_env"]))
            out["name"] = a.get("name", "")
            if admin:
                out |= {k: a.get(k, "") for k in ("host", "port", "user", "from", "to", "reply_to", "from_name",
                                                 *_MAIL_TEXTS)}  # fmt: skip
                out |= {k: a.get(k, []) for k in ("cc", "bcc")}
        return out

    def _notification_config(
        self, db: Store, tenant: str, current_items: list[dict[str, Any]], requested: list[Any]
    ) -> tuple[list[dict[str, Any]], dict[str, str], list[str]]:
        """From what the administrator asks (addresses) to what is stored (variable names)."""
        before = {(a["type"], a.get("name", "")): a for a in current_items}
        has_server = bool(mail_server(self.live_cfg.base, db)[0])
        out: dict[tuple[str, str], dict[str, Any]] = {}
        secret_values: dict[str, str] = {}
        changed: list[str] = []
        for x in requested:
            if not isinstance(x, dict):
                raise Rejection(422, msg("channels_bad_format"))
            _only(x, "type", "events", *_CHANNEL_INPUT.get(str(x.get("type")), ()))
            kind = x.get("type")
            name = (_optional(x, "name", str) or "") if kind == "email" else ""
            if name and not NAME_RE.fullmatch(name):  # it ends up in the name of a variable: checked before that
                raise Rejection(422, msg("email_field_not_valid", field="name"))
            if kind not in CHANNELS or (kind, name) in out:
                raise Rejection(422, msg("one_channel_per_type"))
            prior = before.get((kind, name), {})
            a: dict[str, Any] = {"type": kind, **({"name": name} if name else {})}
            events = _optional(x, "events", list)
            if events is None and "events" in prior:
                a["events"] = prior["events"]
            elif events is not None and set(map(str, events)) != set(TENANT_EVENTS):
                # what every channel got before it could choose is stored as before: nothing
                a["events"] = [e for e in EVENTS if e in events] if set(map(str, events)) <= set(EVENTS) else events
            out[kind, name] = a
            if kind == "console":
                continue
            if x.get("ca"):
                a["ca"] = self._ca(x["ca"])
            if kind == "email":
                self._email_config(tenant, x, prior, a, secret_values, changed)
                if "host" not in a and not has_server:
                    raise Rejection(422, msg("channel_error", kind="email", why=msg("email_no_server")))
                continue
            if _optional(x, "allow_http", bool):
                a["allow_http"] = True
            url, signature = _optional(x, "url", str), _optional(x, "signature", str)
            same_destination = all(a.get(k) == prior.get(k) for k in ("ca", "allow_http"))
            if not url and not (prior and same_destination):
                raise Rejection(422, msg("channel_address_required", kind=kind))
            a["url_env"] = prior.get("url_env") or secret_name(tenant, f"notification-{kind}-url")
            if url:
                try:
                    validate_url(url.strip(), bool(a.get("allow_http")), query=True)
                    check_destination(url.strip(), self.live_cfg.base.network)
                except (ConfigError, ExternalServiceError) as e:
                    raise Rejection(422, msg("channel_error", kind=kind, why=public_message(e))) from e
                except ValueError as e:
                    raise Rejection(422, msg("channel_address_not_valid", kind=kind)) from e
                secret_values[a["url_env"]] = url.strip()
                changed.append(f"new {kind} url")
            if signature:
                a["signature_env"] = prior.get("signature_env") or secret_name(tenant, f"notification-{kind}-signature")
                secret_values[a["signature_env"]] = signature
                changed.append(f"new {kind} signature")
            elif signature is None and prior.get("signature_env"):
                a["signature_env"] = prior["signature_env"]
            if kind == "webhook":
                self._auth_config(tenant, x, prior, a, secret_values, changed, moved=bool(url) or not same_destination)
        return list(out.values()), secret_values, changed

    @staticmethod
    def _auth_config(
        tenant: str, x: Mapping[str, Any], prior: Mapping[str, Any], a: dict[str, Any], secret_values: dict[str, str],
        changed: list[str], *, moved: bool,
    ) -> None:  # fmt: skip
        """The header a webhook authenticates with. Its secret is sent as it is to wherever the channel points, so it
        is never kept across a change of address: whoever cannot read it could otherwise have it sent to them."""
        secret = _optional(x, "auth_secret", str)
        header, user = _optional(x, "auth_header", str), _optional(x, "auth_user", str)
        if secret == "" or (secret is None and not prior.get("auth_env") and header is None and user is None):
            if prior.get("auth_env"):
                changed.append("webhook authentication removed")
            return
        names = {k: v for k, v in (("auth_header", header), ("auth_user", user)) if v is not None}
        if secret is None and not names:  # nothing said: as it was
            names = {k: prior[k] for k in ("auth_header", "auth_user") if k in prior}
        if secret is None and (moved or not prior.get("auth_env")):
            raise Rejection(422, msg("channel_auth_secret_again"))
        a |= names | {"auth_env": prior.get("auth_env") or secret_name(tenant, "notification-webhook-auth")}
        if secret:
            secret_values[a["auth_env"]] = secret
            changed.append("new webhook authentication secret")
        if names != {k: prior[k] for k in ("auth_header", "auth_user") if k in prior}:
            changed.append("webhook authentication header")

    def _email_config(
        self, tenant: str, x: Mapping[str, Any], prior: Mapping[str, Any], a: dict[str, Any],
        secret_values: dict[str, str], changed: list[str],
    ) -> None:  # fmt: skip
        """Where the mail of a client goes. The password is only kept while it would go to the same server, the same
        way and for the same user."""
        for k, kind in (("host", str), ("tls", str), ("user", str), ("from", str), ("port", int), ("to", list),
                        ("cc", list), ("bcc", list), ("reply_to", str), ("from_name", str), ("subject", str),
                        ("body", str), ("html", str)):  # fmt: skip
            v = _optional(x, k, kind)
            if v not in (None, "", []):  # a template keeps its spaces and line breaks
                a[k] = v.strip() if isinstance(v, str) and k not in ("body", "html") else v
        if _optional(x, "allow_plain", bool):
            a["allow_plain"] = True
        try:
            if isinstance(a.get("host"), str):
                addresses(a["host"], 25, self.live_cfg.base.network)
        except ExternalServiceError as e:
            raise Rejection(422, msg("channel_error", kind="email", why=public_message(e))) from e
        except OSError:
            pass  # does not resolve yet: it is checked again on connecting
        password = _optional(x, "password", str)
        same = all(a.get(k) == prior.get(k) for k in ("host", "port", "tls", "user", "allow_plain", "ca"))
        if not a.get("user"):
            pass
        elif password:
            # shorter for a named one: tenant and name at their longest still fit in the name of a variable
            own = f"mail-{a['name']}-password" if a.get("name") else "notification-email-password"
            a["password_env"] = prior.get("password_env") or secret_name(tenant, own)
            secret_values[a["password_env"]] = password
            changed.append("new email password")
        elif password is None and prior.get("password_env") and same:
            a["password_env"] = prior["password_env"]
        else:
            raise Rejection(422, msg("email_password_again"))
        if {k: a.get(k) for k in _MAIL_ROUTE} != {k: prior.get(k) for k in _MAIL_ROUTE}:
            changed.append("email destination")
        if {k: a.get(k) for k in _MAIL_TEXTS} != {k: prior.get(k) for k in _MAIL_TEXTS}:
            changed.append("email template")

    def test_channel(self, p: ApiRequest) -> Any:
        """Sends a notice that says it is a test through one channel of a client, and says how it went. The channel
        is the one saved, with its address, its destination rules and its timeout: nothing typed here is used."""
        cid, kind = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        _only(p.body, "name")
        name = _optional(p.body, "name", str) or ""
        if not self.test_rate.take(p.user.name):
            raise Rejection(429, msg("channel_test_rate"))
        cfg, env = self._read(p)
        tenant = Inventory(p.db).tenant(cid)
        found = [a for a in tenant["notifications"] if a["type"] == kind and kind != "console"]
        channel = next((a for a in found if a.get("name", "") == name), None)
        if channel is None and not name and len(found) == 1:
            channel = found[0]
        if channel is None:
            raise Rejection(404, msg("channel_missing", kind=kind))
        title, error, status_code, delivery = f"[Open Autonomous WAF] {tenant['name']}", "", 0, ""
        try:
            text = msg("notice_test_event", tenant=tenant["name"])
            delivery, status_code = send_test(
                channel, env, self.live_cfg.base.network, title, text, tenant["name"], cfg.mail()
            )
        except OAWError as e:
            error = public_message(e)
        except (OSError, ValueError) as e:
            error = msg("configuration_not_valid", kind=type(e).__name__)
        p.db.audit_admin(p.user.name, "test", f"tenant:{cid}", {"channel": kind, "ok": not error})
        return {"ok": not error, "status": status_code, "delivery": delivery, **self._coded("error", error)}

    # --- the downloaded address lists of the installation -------------------------------

    def feeds(self, p: ApiRequest) -> Any:
        settings = feeds.config(p.db)
        out = []
        for k, v in feeds.FEEDS.items():
            saved = feeds.data(p.db, k)
            out.append({
                "id": k, "name": v.name, "kind": v.kind, "home": v.home, "enabled": k in settings["enabled"],
                "entries": saved.get("entries", 0), "updated": saved.get("updated", 0), "tried": saved.get("tried", 0),
                "failed": saved.get("failed", []), "sources": [x.label for x in v.sources],
                "waiting": k in settings["enabled"]
                and (not saved.get("tried") or settings["requested"].get(k, 0) > saved["tried"]),
            })  # fmt: skip
        return {"feeds": out, "hour": settings["hour"], "own": settings["own"]}

    def set_feeds(self, p: ApiRequest) -> Any:
        _only(p.body, "enabled", "hour", "own")
        chosen = _optional(p.body, "enabled", list) or []
        hour = p.body.get("hour", feeds.HOUR)
        own = _optional(p.body, "own", list) or []
        if any(x not in feeds.FEEDS for x in chosen) or type(hour) is not int or not 0 <= hour <= 23:
            raise Rejection(422, msg("feeds_not_valid"))
        try:
            ranges = feeds.own_ranges(str(x) for x in own)
        except ValueError as e:
            bad = str(e).split("'")[1] if "'" in str(e) else str(e)
            raise Rejection(422, msg("feeds_own_not_valid", value=bad)) from e
        with p.db.transaction():
            settings = feeds.config(p.db)
            enabled = [k for k in feeds.FEEDS if k in chosen]
            feeds.save(p.db, settings | {"enabled": enabled, "hour": hour, "own": ranges})
            p.db.audit_admin(
                p.user.name, "change", "feeds",
                {"lists": ", ".join(enabled) or "none", "hour": hour, "own": len(ranges)},
            )  # fmt: skip
        self.watcher.wake.set()
        return {"ok": True}

    def update_feeds(self, p: ApiRequest) -> Any:
        """Asks the watcher to download again now. A list fetched a moment ago is not fetched again."""
        _only(p.body)
        with p.db.transaction():
            settings = feeds.config(p.db)
            now = int(time.time())
            feeds.save(p.db, settings | {"requested": {k: now for k in settings["enabled"]}})
            p.db.audit_admin(p.user.name, "update", "feeds", {})
        self.watcher.wake.set()
        return {"ok": True}

    # --- threat intelligence of a client -----------------------------------------------

    def _intel_of(self, p: ApiRequest) -> tuple[str, str]:
        cid, provider = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        Inventory(p.db).tenant(cid)
        if provider not in intel.PROVIDERS:
            raise Rejection(404, msg("not_found"))
        return cid, provider

    def intel(self, p: ApiRequest) -> Any:
        """Which services this client can use and has set up. The keys are never given back."""
        cid = _path_ident(p.parts[0])
        Inventory(p.db).tenant(cid)
        _, env = self._read(p)
        saved = intel.configured(p.db, cid)
        return {"providers": [{
            "id": k, "name": v.name, "enabled": bool(saved.get(k, {}).get("enabled")),
            "has_key": bool(env.get(str(saved.get(k, {}).get("secret_env", "")))),
        } for k, v in intel.PROVIDERS.items()]}  # fmt: skip

    def set_intel(self, p: ApiRequest) -> Any:
        cid, provider = self._intel_of(p)
        _only(p.body, "enabled", "key")
        enabled = _optional(p.body, "enabled", bool) is not False
        key = _text(p.body, "key", 200, default_value="").strip()
        _, env = self._read(p)
        secret = intel.secret_name(cid, provider)
        if enabled and not key and not env.get(secret):
            raise Rejection(422, msg("intel_key_missing"))

        def apply_change(inv: Inventory) -> dict[str, str]:
            saved = intel.configured(inv.db, cid)
            saved[provider] = {"enabled": enabled, "secret_env": secret}
            intel.save(inv.db, cid, saved)
            changed = {"intel": intel.PROVIDERS[provider].name, "enabled": str(enabled)}
            inv.db.audit_admin(p.user.name, "change", f"tenant:{cid}", changed | ({"key": "new"} if key else {}))
            return {secret: key} if key else {}

        self._write(p, apply_change)
        return {"ok": True}

    def remove_intel(self, p: ApiRequest) -> Any:
        cid, provider = self._intel_of(p)
        _only(p.body)

        def apply_change(inv: Inventory) -> dict[str, str]:
            saved = intel.configured(inv.db, cid)
            if saved.pop(provider, None) is None:
                raise Rejection(404, msg("not_found"))
            intel.save(inv.db, cid, saved)
            inv.db.audit_admin(p.user.name, "remove", f"tenant:{cid}", {"intel": intel.PROVIDERS[provider].name})
            return {}

        self._write(p, apply_change, [intel.secret_name(cid, provider)])
        return {"ok": True}

    def test_intel(self, p: ApiRequest) -> Any:
        """Asks about one public address with the saved key."""
        cid, provider = self._intel_of(p)
        _only(p.body)
        if not self.test_rate.take(p.user.name):
            raise Rejection(429, msg("channel_test_rate"))
        _, env = self._read(p)
        key = env.get(str(intel.configured(p.db, cid).get(provider, {}).get("secret_env", "")), "")
        if not key:
            raise Rejection(422, msg("intel_key_missing"))
        error = ""
        try:
            client = intel.client_for(provider, key, self.live_cfg.base.network, 10.0)
            intel.PROVIDERS[provider].score(client, intel.TEST_ADDRESS)
        except (OAWError, OSError, ValueError) as e:
            error = public_message(e)
        p.db.audit_admin(
            p.user.name, "test", f"tenant:{cid}", {"intel": intel.PROVIDERS[provider].name, "ok": not error}
        )
        return {"ok": not error, **self._coded("error", error)}

    # --- the mail server of the platform ---------------------------------------------

    def mail_server(self, p: ApiRequest) -> Any:
        """The mail server of the platform. The password is never shown: only whether there is one."""
        cfg, env = self._read(p)
        server = cfg.mail_server
        shown: dict[str, Any] | None = None
        if server:
            keys = ("host", "port", "tls", "user", "from", "from_name", "reply_to")
            shown = {k: server.get(k, "") for k in keys}
            shown |= {"allow_plain": bool(server.get("allow_plain")), "ca": os.path.basename(server.get("ca") or "")}
            shown["has_password"] = bool(server.get("password_env") and env.get(server["password_env"]))
        source = "none" if not server else "console" if cfg.mail_server_from_web else "file"
        return {"server": shown, "source": source, "used_by": self._mail_users(p.db)}

    @staticmethod
    def _mail_users(db: Store) -> list[str]:
        """The clients with an email notification that goes through the server of the platform."""
        return [
            c["id"] for c in Inventory(db).tenants()
            if any(a["type"] == "email" and "host" not in a for a in c["notifications"])
        ]  # fmt: skip

    def _change_mail_server(self, p: ApiRequest, change: Callable[[Store], tuple[str, dict[str, str]]]) -> None:
        """Who sets it decides where the notices of every client that uses it go: the password is asked for again,
        and the global channels are told."""
        self._confirm(p)
        if self.live_cfg.base.mail_server:
            raise Rejection(422, msg("mail_server_in_file"))

        def apply_change(inv: Inventory) -> dict[str, str]:
            what, secret_values = change(inv.db)
            inv.db.audit_admin(p.user.name, what, "mail-server", {})
            self._notice(inv.db, "", msg("notice_mail_server", by=p.user.name))
            return secret_values

        self._write(p, apply_change)

    def set_mail_server(self, p: ApiRequest) -> Any:
        _only(p.body, "host", "port", "tls", "allow_plain", "user", "password", "from", "from_name", "reply_to", "ca",
              "current_password")  # fmt: skip
        given: dict[str, Any] = {}
        for k, kind in (("host", str), ("tls", str), ("user", str), ("from", str), ("port", int), ("from_name", str),
                        ("reply_to", str), ("ca", str)):  # fmt: skip
            v = _optional(p.body, k, kind)
            if v not in (None, ""):
                given[k] = v.strip() if isinstance(v, str) else v
        if _optional(p.body, "allow_plain", bool):
            given["allow_plain"] = True
        password = _optional(p.body, "password", str)

        def change(db: Store) -> tuple[str, dict[str, str]]:
            prior, _ = mail_server(self.live_cfg.base, db)
            data = dict(given)
            same_ca = bool(prior.get("ca")) and data.get("ca") == os.path.basename(str(prior["ca"]))
            if data.get("ca"):
                data["ca"] = prior["ca"] if same_ca else self._ca(data["ca"])
            secret_values: dict[str, str] = {}
            # the password is only kept while it would go to the same server, the same way and for the same user
            same = all(data.get(k) == prior.get(k) for k in ("host", "port", "tls", "user", "allow_plain", "ca"))
            if not data.get("user"):
                pass
            elif password:
                data["password_env"] = MAIL_SERVER_SECRET
                secret_values[MAIL_SERVER_SECRET] = password
            elif password is None and prior.get("password_env") and same:
                data["password_env"] = prior["password_env"]
            else:
                raise Rejection(422, msg("email_password_again"))
            try:
                checked = check_server(data)
                addresses(checked["host"], checked["port"], self.live_cfg.base.network)
            except (ConfigError, ExternalServiceError) as e:
                raise Rejection(422, msg("channel_error", kind="email", why=public_message(e))) from e
            except OSError:
                pass  # does not resolve yet: it is checked again on connecting
            save_mail_server(db, checked)
            return ("update" if prior else "add"), secret_values

        self._change_mail_server(p, change)
        return {"ok": True}

    def remove_mail_server(self, p: ApiRequest) -> Any:
        _only(p.body, "current_password")

        def change(db: Store) -> tuple[str, dict[str, str]]:
            if users := self._mail_users(db):
                raise Rejection(422, msg("mail_server_in_use", clients=", ".join(users)))
            save_mail_server(db, {})
            return "remove", {}

        self._change_mail_server(p, change)
        return {"ok": True}

    def test_mail_server(self, p: ApiRequest) -> Any:
        """Sends a test to the address the administrator types, through the server as it is saved."""
        _only(p.body, "to")
        to = _text(p.body, "to", 320).strip()
        if not self.test_rate.take(p.user.name):
            raise Rejection(429, msg("channel_test_rate"))
        cfg, env = self._read(p)
        if not cfg.mail_server:
            raise Rejection(404, msg("email_no_server"))
        channel = {"type": "email", "to": [to]}
        error, delivery = "", ""
        try:
            text = msg("notice_mail_server_test")
            delivery, _ = send_test(channel, env, None, "[Open Autonomous WAF]", text, "", cfg.mail())
        except OAWError as e:
            error = public_message(e)
        except (OSError, ValueError) as e:
            error = msg("configuration_not_valid", kind=type(e).__name__)
        p.db.audit_admin(p.user.name, "test", "mail-server", {"ok": not error})
        return {"ok": not error, "delivery": delivery, **self._coded("error", error)}

    def _write(
        self, p: ApiRequest, change: Callable[[Inventory], dict[str, str]], retired: Collection[str] = ()
    ) -> None:  # fmt: skip
        """Changes inventory, audit log and secrets at once.

        The database is a transaction, but the secrets file is not part of it: it is written before
        committing and, if something fails, it is left as it was. If the process dies right in between, the
        file keeps a secret that nothing uses, never an inventory change without its secret. ``retired``: names that
        may be out of use after the change, even if they are not of the ones given today.
        """
        cfg, _ = self._read(p)
        path = self.live_cfg.secrets_file
        with self.live_cfg.lock:
            before = path.read_bytes() if path.exists() else None
            try:
                with p.db.transaction():
                    secret_values = change(Inventory(p.db, p.user.name, cfg.permissions))
                    self._store_secrets(cfg, secret_values)
            except BaseException:
                restore_secrets(path, before)
                raise
            prune_secrets(p.db, cfg, path, retired)
        self.watcher.wake.set()

    # --- tenants -------------------------------------------------------------------

    def add_tenant(self, p: ApiRequest) -> Any:
        _only(p.body, "id", "name", "contact", "use_llm", "notifications", "language")
        cid = _ident(p.body.get("id"), "tenant")
        name = _text(p.body, "name", 100)
        contact = _text(p.body, "contact", 200, default_value="")
        language = _text(p.body, "language", 5, default_value="en")
        use_llm = _optional(p.body, "use_llm", bool)
        requested = _optional(p.body, "notifications", list) or []

        def apply_change(inv: Inventory) -> dict[str, str]:
            notifications, secret_values, _ = self._notification_config(p.db, cid, [], requested)
            inv.add_tenant(
                cid, name, contact=contact, use_llm=use_llm is not False, notifications=notifications, language=language
            )
            return secret_values

        self._write(p, apply_change)
        return {"ok": True, "id": cid}

    def update_tenant(self, p: ApiRequest) -> Any:
        cid = _path_ident(p.parts[0])
        _only(p.body, "name", "contact", "use_llm", "notifications", "active", "language")
        changes = {k: _optional(p.body, k, str) for k in ("name", "contact", "language")}
        changes |= {k: _optional(p.body, k, bool) for k in ("use_llm", "active")}
        requested = _optional(p.body, "notifications", list)
        retired: list[str] = []

        def apply_change(inv: Inventory) -> dict[str, str]:
            notifications: list[dict[str, Any]] | None = None
            retired.extend(str(a[k]) for a in inv.tenant(cid)["notifications"] for k in CHANNEL_SECRETS if a.get(k))
            secret_values: dict[str, str] = {}
            changed: list[str] = []
            if requested is not None:
                notifications, secret_values, changed = self._notification_config(
                    p.db, cid, inv.tenant(cid)["notifications"], requested
                )
            inv.update_tenant(cid, **changes, notifications=notifications, note=", ".join(changed))
            return secret_values

        self._write(p, apply_change, retired)
        return {"ok": True}

    # --- connections ---------------------------------------------------------------

    def _data(self, kind: str, data: Mapping[str, Any]) -> dict[str, Any]:
        d = {k: v for k, v in data.items() if v not in (None, "")}
        for k, v in d.items():
            if k in _NUMBERS:
                label, minimum, maximum = _NUMBERS[k]
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not minimum <= v <= maximum:
                    raise Rejection(422, msg("number_range", field=label, key=k, minimum=minimum, maximum=maximum))
            elif k == "allow_http":
                if not isinstance(v, bool):
                    raise Rejection(422, msg("allow_http_boolean"))
            elif not isinstance(v, str) or len(v) > 500:
                raise Rejection(422, msg("connection_values_text"))
        if "ca" in d:
            d["ca"] = self._ca(d["ca"])
        for k in ("url", "login_url"):  # warns on saving; what counts is the check on connecting
            if isinstance(d.get(k), str):
                try:
                    check_destination(d[k], self.live_cfg.base.network)
                except ValueError as e:
                    raise Rejection(422, msg("connection_url_not_valid")) from e
        if d.get("allow_http") is False:
            del d["allow_http"]
        if self.demo_url and kind == "cloudflare" and "url" not in d:
            d |= {"url": self.demo_url, "pause": 0}
        return d

    def connections(self, p: ApiRequest) -> Any:
        cid = _path_ident(p.parts[0])
        _, env = self._read(p)
        inv = Inventory(p.db)
        inv.tenant(cid)
        services = inv.services(cid)
        out = []
        for c in inv.connections(cid):
            data = dict(c["data"])
            for k in ("ca", "path"):
                if data.get(k):
                    data[k] = os.path.basename(data[k])
            use_it = [
                s["id"]
                for s in services
                if c["id"] in (s["config"].get("connection"), s["config"].get("waf_connection"))
            ]
            out.append({
                "id": c["id"], "type": c["type"], "data": data, "active": c["active"],
                "has_secret": bool(env.get(c["secret_env"])) if c["secret_env"] else False, "services": use_it,
                "check": self._check_of(p.db, cid, c["id"]),
            })  # fmt: skip
        return {"connections": out}

    # --- the last test of each connection -------------------------------------------

    @staticmethod
    def _check_of(db: Store, tenant: str, cid: str) -> dict[str, Any]:
        value = db.setting(f"connection_check:{tenant}/{cid}")
        if not value:
            return {"state": "unverified", "date": None}
        ok, _, when = value.partition(":")
        return {"state": "verified" if ok == "ok" else "failing", "date": int(when)}

    @staticmethod
    def _record_check(db: Store, tenant: str, cid: str, ok: bool | None) -> None:
        """``None`` forgets it: what was verified is no longer what is stored."""
        value = "" if ok is None else f"{'ok' if ok else 'failed'}:{int(time.time())}"
        db.set_setting(f"connection_check:{tenant}/{cid}", value)

    def add_connection(self, p: ApiRequest) -> Any:
        tenant = _path_ident(p.parts[0])
        _only(p.body, "id", "type", "data", "secret")
        cid, kind = _ident(p.body.get("id"), "connection"), _text(p.body, "type", 40)
        if kind == "file":
            raise Rejection(422, msg("file_connection_not_from_api"))
        if kind not in KINDS:
            raise Rejection(422, msg("connection_type_choose"))
        requested = _optional(p.body, "data", dict) or {}
        secret = _optional(p.body, "secret", str)
        if kind in WITH_SECRET and not (secret and secret.strip()):
            raise Rejection(422, msg("connection_secret_missing"))

        def apply_change(inv: Inventory) -> dict[str, str]:
            data = self._data(kind, requested)
            name = inv.add_connection(tenant, cid, kind, data, with_secret=bool(secret))
            return {name: secret} if secret else {}

        self._write(p, apply_change)
        self._record_check(p.db, tenant, cid, None)
        return {"ok": True, "id": cid}

    def update_connection(self, p: ApiRequest) -> Any:
        tenant, cid = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        _only(p.body, "data", "secret", "active")
        requested = _optional(p.body, "data", dict)
        secret = _optional(p.body, "secret", str)
        active = _optional(p.body, "active", bool)
        if secret is not None and not secret.strip():
            raise Rejection(422, msg("secret_empty_or_multiline"))

        retired: list[str] = []

        def apply_change(inv: Inventory) -> dict[str, str]:
            c = inv.connection(tenant, cid)
            retired.append(c["secret_env"])  # one from before 0.9.0 has another name, and goes when it is not used
            if c["type"] == "file":
                raise Rejection(422, msg("file_connection_not_from_api"))
            data = None if requested is None else self._data(c["type"], requested)
            moved = data is not None and any(data.get(k) != c["data"].get(k) for k in DESTINATION_KEYS)
            if moved and c["secret_env"] and not secret:
                raise Rejection(422, msg("secret_again_required"))
            name = inv.update_connection(
                tenant, cid, data, active=active, with_secret=True if secret else None,
                note="new secret" if secret else "",
            )  # fmt: skip
            return {name: secret} if secret else {}

        self._write(p, apply_change, retired)
        self._record_check(p.db, tenant, cid, None)
        return {"ok": True}

    def _waf_account(self, p: ApiRequest, connection: Mapping[str, Any]) -> Applier:
        """The WAF a connection gives access to, to see its domains."""
        _, env = self._read(p)
        provider = next((a for a in APPLIERS.values() if a.connection == connection["type"]), None)
        if provider is None or not connection["active"]:
            names = " or ".join(a.name for a in APPLIERS.values())
            raise Rejection(422, msg("waf_connection_needed", names=names))
        token = env.get(connection["secret_env"], "")
        if not token:
            raise Rejection(422, msg("connection_without_secret"))
        url = str(connection["data"].get("url", provider.url))
        return provider.create(token, url, network=self.live_cfg.base.network)

    def zones(self, p: ApiRequest) -> Any:
        tenant = _path_ident(p.parts[0])
        _only(p.body, "connection")
        cid = _ident(p.body.get("connection"), "connection")
        api = self._waf_account(p, Inventory(p.db).connection(tenant, cid))
        try:
            return {"zones": [{"id": z.id, "name": z.name, "plan": z.plan} for z in api.zones()]}
        except (KeyError, TypeError) as e:
            raise ExternalServiceError(msg("cloudflare_bad_response")) from e

    def sites(self, p: ApiRequest) -> Any:
        """What an F5 Distributed Cloud connection can see, to choose from: namespaces, or those of one."""
        tenant, cid = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        _only(p.body, "namespace")
        namespace = _optional(p.body, "namespace", str)
        _, env = self._read(p)
        connection = Inventory(p.db).connection(tenant, cid)
        if connection["type"] != "f5_xc" or not connection["active"]:
            raise Rejection(422, msg("connection_has_no_sites"))
        cfg = {**connection["data"], "type": "f5_xc", "secret_env": connection["secret_env"]}
        listing = f5_xc.F5Listing(cfg, env, self.live_cfg.base.network)
        if namespace is None:
            return {"namespaces": listing.namespaces()}
        if not re.fullmatch(capabilities.SERVICE_FIELDS["f5_xc"][0]["pattern"], namespace):
            raise Rejection(422, msg("source_field_not_valid", field="namespace"))
        return {"load_balancers": listing.load_balancers(namespace)}

    def test_run(self, p: ApiRequest) -> Any:
        """Reads the last closed window and counts it, without storing anything but whether the connection works."""
        tenant, cid = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        _only(p.body, "service", "config")
        inv = Inventory(p.db)
        connection = inv.connection(tenant, cid)
        if connection["type"] == "file":
            raise Rejection(422, msg("file_connection_not_from_api"))
        config = _optional(p.body, "config", dict)
        given = config is not None  # a query still being written may fail without the connection being at fault
        try:
            result = self._try_connection(p, tenant, connection, config)
        except (ExternalServiceError, SourceError):
            if not given:
                self._record_check(p.db, tenant, cid, False)
            raise
        self._record_check(p.db, tenant, cid, True)
        return result

    def _try_connection(
        self, p: ApiRequest, tenant: str, connection: Mapping[str, Any], config: dict[str, Any] | None
    ) -> dict[str, Any]:
        inv, cid = Inventory(p.db), str(connection["id"])
        if p.body.get("service") is not None:
            config = inv.service(tenant, _ident(p.body["service"], "service"))["config"]
        elif config is None:
            use_it = [s for s in inv.services(tenant) if s["active"] and s["config"].get("connection") == cid]
            config = use_it[0]["config"] if use_it else None
        if config is None:
            if connection["type"] != "cloudflare":
                raise Rejection(422, msg("test_needs_service_config"))
            return {"ok": True, "zones": len(self._waf_account(p, connection).zones())}
        s = inv.build(tenant, "test", {**config, "connection": cid})
        c = self._core(p, services={s.name: s})
        v = c.read_window(s, s.cutoff(int(time.time())) - s.window_minutes * 60)
        return {"ok": True, "requests": v.valid_count, "unreadable": v.invalid, "without_ja4": v.without_ja4,
                "without_asn": v.without_asn, "minutes": s.window_minutes, "mitigated": v.mitigated,
                "missing_fields": c.missing_fields(s, v)}  # fmt: skip

    # --- services ------------------------------------------------------------------

    def _service_config(self, config: Mapping[str, Any]) -> None:
        for k in ("connection", "waf_connection"):
            if config.get(k) is not None:
                _ident(config[k], "connection")
        domain = config.get("domain")
        if domain is not None and not (isinstance(domain, str) and len(domain) <= 253):
            raise Rejection(422, msg("domain_length"))

    def add_service(self, p: ApiRequest) -> Any:
        tenant = _path_ident(p.parts[0])
        sid = _ident(p.body.get("id"), "service")
        config = {k: v for k, v in p.body.items() if k not in ("id", "current_password")}
        self._service_config(config)
        sensitive, own_account = self._guard_service(p, tenant, {}, config, True)

        def apply_change(inv: Inventory) -> dict[str, str]:
            inv.add_service(tenant, sid, config)
            self._zone_still_free(inv, tenant, config, own_account)
            self._tell_of_settings(inv.db, f"{tenant}/{sid}", sensitive, p.user.name)
            return {}

        self._write(p, apply_change)
        return {"ok": True, "id": sid, "name": f"{tenant}/{sid}", "warnings": self._limits(p, f"{tenant}/{sid}")}

    def update_service(self, p: ApiRequest) -> Any:
        tenant, sid = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        active = _optional(p.body, "active", bool)
        changes = {k: v for k, v in p.body.items() if k not in ("active", "current_password")}
        self._service_config(changes)
        current = Inventory(p.db).service(tenant, sid)
        config = {k: v for k, v in (current["config"] | changes).items() if v is not None}
        alive = current["active"] if active is None else active
        sensitive, own_account = (
            self._guard_service(p, tenant, current["config"], config, False, revived=not current["active"])
            if alive
            else ([], False)
        )

        def apply_change(inv: Inventory) -> dict[str, str]:
            inv.update_service(tenant, sid, changes or None, active=active)
            if alive:
                self._zone_still_free(inv, tenant, config, own_account)
            self._tell_of_settings(inv.db, f"{tenant}/{sid}", sensitive, p.user.name)
            return {}

        name = f"{tenant}/{sid}"
        before = self._core(p)
        if previous := before.cfg.services.get(name):  # the unstamped history was grouped with the current settings
            grouping = Normalizer(previous.paths, previous.ua_tokens).fingerprint
            p.db.stamp_grouping(name, grouping, previous.window_minutes)
        self._write(p, apply_change)
        after = self._core(p)
        new = after.cfg.services.get(name)
        return {
            "ok": True, "reload_history": bool(new and after.stale_history(new)),
            "warnings": self._limits(p, name),
        }  # fmt: skip

    def _guard_service(
        self,
        p: ApiRequest,
        tenant: str,
        before: Mapping[str, Any],
        after: Mapping[str, Any],
        new: bool,
        *,
        revived: bool = False,
    ) -> tuple[list[str], bool]:
        """What decides where rules end up is asked for twice and checked against the client's own account.

        Returns the sensitive settings that change, and whether a Cloudflare account of the client was asked.
        ``before`` is empty for a new service. A removed one that comes back (``revived``) turns creation on again.
        """
        enabling = after.get("allow_apply") is True and (revived or before.get("allow_apply") is not True)
        keys: tuple[str, ...] = ("zone", "target") if new else ("zone", "target", "waf")
        if after.get("allow_apply") is True:
            keys += ("connection", "waf_connection", "dual_approval")
        changed = [] if new else [k for k in keys if before.get(k) != after.get(k)]
        if enabling:
            changed.insert(0, "allow_apply")
        if changed:
            self._confirm(p)
        zone = str(after.get("zone") or "")
        moved = any(before.get(k) != after.get(k) for k in ("zone", "waf", "connection", "waf_connection"))
        if after.get("waf") != "cloudflare" or not ZONE_RE.fullmatch(zone) or not (moved or enabling or revived):
            return changed, False
        inv = Inventory(p.db)
        inv.tenant(tenant)
        self._zone_still_free(inv, tenant, after, False)
        connections = {c["id"]: c for c in inv.connections(tenant) if c["active"] and c["type"] == "cloudflare"}
        own = connections.get(str(after.get("waf_connection") or after.get("connection")))
        if own is None:
            if after.get("allow_apply") is True:
                raise Rejection(422, msg("apply_needs_own_connection"))
            return changed, False
        try:
            visible = {z.id for z in self._waf_account(p, own).zones()}
        except (KeyError, TypeError) as e:
            raise ExternalServiceError(msg("cloudflare_bad_response")) from e
        if zone not in visible:
            raise Rejection(422, msg("zone_not_visible"))
        return changed, True

    @staticmethod
    def _zone_still_free(inv: Inventory, tenant: str, config: Mapping[str, Any], own_account: bool) -> None:
        """One domain, one client: a rule created for one must not land on the traffic of another."""
        if config.get("waf") == "cloudflare" and inv.zone_of_others(tenant, str(config.get("zone") or "")):
            raise Rejection(422, msg("zone_of_another_client"))

    def _tell_of_settings(self, db: Store, service: str, changed: list[str], by: str) -> None:
        if changed:
            what = ", ".join(changed)
            self._notice(db, "", msg("notice_service_settings", service=service, what=what, by=by))

    def _limits(self, p: ApiRequest, name: str) -> list[dict[str, Any]]:
        """What the service that has just been saved will not be able to do with that source."""
        s = self._core(p).cfg.services.get(name)
        return [item(x) for x in s.limits] if s else []

    def reload_history(self, p: ApiRequest) -> Any:
        tenant, sid = _path_ident(p.parts[0]), _path_ident(p.parts[1])
        _only(p.body)
        name = f"{tenant}/{sid}"
        if name not in self._read(p)[0].services:
            raise Rejection(404, msg("not_found"))
        self.watcher.request_reload(name)
        return {"ok": True}

    # --- models --------------------------------------------------------------------

    def _model_settings(self, db: Store, user: str = "oaw") -> ModelSettings:
        return ModelSettings(db, self.live_cfg.base, user)

    def models(self, p: ApiRequest) -> Any:
        """Providers, connections and who does each role. Of the keys, only whether they are there."""
        cfg, env = self._read(p)
        settings = self._model_settings(p.db)
        own, agents = settings.own(), self.agents(p)
        out = []
        for name, m in settings.all().items():
            out.append({
                "id": name, "provider": m["provider"], "url": connection_url(m), "allow_http": bool(m.get("allow_http")),
                "ca": os.path.basename(str(m.get("ca") or "")),
                "has_secret": bool(m.get("secret_env") and env.get(m["secret_env"])), "read_only": name not in own,
                "used_by": [r for r, a in agents["agents"].items() if a and a["connection"] == name],
                "check": self._check_of(p.db, SERVER, name),
            })  # fmt: skip
        return {
            "providers": [
                {"id": x.id, "name": x.name, "url": x.url, "needs_secret": x.needs_secret, "needs_url": not x.url,
                 "hosted": x.hosted, "schema": "strict" if x.strict else "prompt"}
                for x in PROVIDERS.values()
            ],
            "roles": list(AGENT_ROLES), "connections": out, **agents,
            "timeout_seconds": cfg.review_timeout, "budget_seconds": cfg.review_budget,
            "presets": [{"id": k, "recommended": k == "hosted", "uses": dict(zip(AGENT_ROLES, v, strict=True))}
                        for k, v in MODEL_PRESETS.items()],
        }  # fmt: skip

    def agents(self, p: ApiRequest) -> Any:
        agents, from_console = self._model_settings(p.db).agents()
        return {"agents": agents, "agents_source": "console" if from_console else "file"}

    def _change_models(self, p: ApiRequest, what: str, change: Callable[[ModelSettings], dict[str, str]]) -> None:
        """It decides where figures of every client go, and without reviewers nobody can hold a rule back: the password
        is asked for again and the global channels are told."""
        self._confirm(p)

        def apply_change(inv: Inventory) -> dict[str, str]:
            secret_values = change(self._model_settings(inv.db, p.user.name))
            self._notice(inv.db, "", msg("notice_models", what=what, by=p.user.name))
            return secret_values

        self._write(p, apply_change)

    def _model_data(self, data: Mapping[str, Any]) -> dict[str, Any]:
        """The data of a connection as they are stored, without the key."""
        out: dict[str, Any] = {k: v for k, v in data.items() if v not in (None, "", False)}
        if out.get("ca"):
            out["ca"] = self._ca(out["ca"])
        if out.get("url"):
            try:
                check_destination(validate_url(out["url"], bool(out.get("allow_http"))), self.live_cfg.base.network)
            except ValueError as e:
                raise Rejection(422, msg("connection_url_not_valid")) from e
        return out

    def _model_body(self, p: ApiRequest) -> tuple[dict[str, Any], str]:
        """What arrives, checked by type, and the key apart."""
        given: dict[str, Any] = {k: _optional(p.body, k, str) for k in ("url", "ca") if k in p.body}
        if "allow_http" in p.body:
            given["allow_http"] = _optional(p.body, "allow_http", bool)
        if any(isinstance(v, str) and len(v) > 500 for v in given.values()):
            raise Rejection(422, msg("connection_values_text"))
        secret = _optional(p.body, "secret", str)
        if secret is not None and not secret.strip():
            raise Rejection(422, msg("secret_empty_or_multiline"))
        return {k: v.strip() if isinstance(v, str) else v for k, v in given.items()}, secret or ""

    def add_model_connection(self, p: ApiRequest) -> Any:
        _only(p.body, "id", "provider", "url", "secret", "ca", "allow_http", "current_password")
        cid, provider = _ident(p.body.get("id"), "connection"), _text(p.body, "provider", 40)
        given, secret = self._model_body(p)
        data = self._model_data({"provider": provider, **given})

        def change(settings: ModelSettings) -> dict[str, str]:
            name = settings.add(cid, data, with_secret=bool(secret))
            return {name: secret} if secret else {}

        self._change_models(p, cid, change)
        self._record_check(p.db, SERVER, cid, None)
        return {"ok": True, "id": cid}

    def update_model_connection(self, p: ApiRequest) -> Any:
        cid = _path_ident(p.parts[0])
        _only(p.body, "url", "secret", "ca", "allow_http", "current_password")
        given, secret = self._model_body(p)
        current = self._own_model(p, cid)
        before = {k: v for k, v in current.items() if k != "secret_env"}
        # the page sends back the name of the certificate it was shown: only another one is looked up
        same_ca = "ca" not in given or given["ca"] == os.path.basename(str(before.get("ca") or ""))
        merged = {**before, **given}
        data = self._model_data({k: v for k, v in merged.items() if not (same_ca and k == "ca")})
        if same_ca and before.get("ca"):
            data["ca"] = before["ca"]
        moved = connection_url(data) != connection_url(before) or any(
            data.get(k) != before.get(k) for k in ("ca", "allow_http")
        )
        if moved and current.get("secret_env") and not secret:
            raise Rejection(422, msg("secret_again_required"))

        def change(settings: ModelSettings) -> dict[str, str]:
            name = settings.update(cid, data, new_secret=bool(secret))
            return {name: secret} if secret else {}

        self._change_models(p, cid, change)
        self._record_check(p.db, SERVER, cid, None)
        return {"ok": True}

    def _own_model(self, p: ApiRequest, cid: str) -> dict[str, Any]:
        settings = self._model_settings(p.db)
        if cid in self.live_cfg.base.models:
            raise Rejection(422, msg("model_connection_from_file"))
        if (found := settings.own().get(cid)) is None:
            raise Rejection(404, msg("model_connection_missing", name=cid))
        return found

    def remove_model_connection(self, p: ApiRequest) -> Any:
        cid = _path_ident(p.parts[0])
        _only(p.body, "current_password")

        def change(settings: ModelSettings) -> dict[str, str]:
            settings.remove(cid)
            return {}

        self._change_models(p, cid, change)
        self._record_check(p.db, SERVER, cid, None)
        return {"ok": True}

    def _model_connection(self, p: ApiRequest) -> ModelConnection:
        cid = _path_ident(p.parts[0])
        cfg, env = self._read(p)
        if cid not in cfg.models:
            raise Rejection(404, msg("model_connection_missing", name=cid))
        network = self.live_cfg.base.network if cid in cfg.models_from_web else None
        return ModelConnection(cid, cfg.models[cid], env, network)

    def list_models(self, p: ApiRequest) -> Any:
        return {"models": self._model_connection(p).models()}

    def test_model_connection(self, p: ApiRequest) -> Any:
        """Lists the models and, given one, asks it for next to nothing."""
        _only(p.body, "model")
        model = _text(p.body, "model", 200, default_value="").strip()
        connection = self._model_connection(p)
        try:
            start = time.monotonic()
            try:
                found = connection.models()
            except ExternalServiceError as e:
                # a server that imitates OpenAI may have no list: the model that is given is enough to try it
                if connection.provider.id != "openai_compatible" or e.status_code not in (404, 405, 501):
                    raise
                if not model:
                    raise Rejection(422, msg("model_list_missing")) from e
                found = []
            listed = round(1_000 * (time.monotonic() - start))
            ping = connection.ping(model) if model else None
        except ExternalServiceError:
            self._record_check(p.db, SERVER, connection.name, False)
            raise
        self._record_check(p.db, SERVER, connection.name, True)
        return {"ok": True, "models": found, "list_ms": listed, "ping_ms": ping}

    def assign_agents(self, p: ApiRequest) -> Any:
        _only(p.body, "agents", "reset", "current_password")
        reset, agents = _optional(p.body, "reset", bool), _optional(p.body, "agents", dict)
        if bool(reset) == (agents is not None):
            raise Rejection(422, msg("agents_not_valid"))

        def change(settings: ModelSettings) -> dict[str, str]:
            settings.assign(agents)
            return {}

        self._change_models(p, "agents", change)
        return {"ok": True}

    # --- users ---------------------------------------------------------------------

    def _confirm(self, p: ApiRequest) -> None:
        """A session left open, or stolen, is not enough for what can end in rules on a client's WAF."""
        given = p.body.get("current_password")
        if not isinstance(given, str) or not given:
            raise Rejection(422, msg("current_password_required"))
        with self.attempts.turn(p.ip, p.user.name) as failure:
            if Auth(p.db).verify(p.user.name, given[:2_000]) is None:
                failure()
                raise Rejection(422, msg("current_password_wrong"))

    def users(self, p: ApiRequest) -> Any:
        auth = Auth(p.db)
        blocked = self.attempts.delayed()
        for name, until in auth.code_delays().items():  # wrong codes of the second factor, kept per account
            blocked[name] = max(blocked.get(name, 0), until)
        return {
            "users": [
                {"name": u.name, "role": u.role, "tenants": list(u.tenants), "active": u.active,
                 "profiles": list(u.profiles), "read_only": list(u.read_only), "locked": u.name in blocked, "locked_until": blocked.get(u.name)}
                for u in auth.users()
            ]
        }  # fmt: skip

    @staticmethod
    def _tenant_list(body: Mapping[str, Any]) -> list[str] | None:
        entries: list[str] | None = _optional(body, "tenants", list)
        if entries is not None:
            for x in entries:
                _ident(x, "tenant")
        return entries

    @staticmethod
    def _profile_list(body: Mapping[str, Any]) -> list[str] | None:
        entries: list[str] | None = _optional(body, "profiles", list)
        if entries is not None:
            for x in entries:
                _ident(x, "profile")
        return entries

    def add_user(self, p: ApiRequest) -> Any:
        _only(p.body, "name", "password", "role", "tenants", "profiles", "current_password")
        name, key = _text(p.body, "name", 64), _text(p.body, "password", 1_024)
        profiles, tenants = self._profile_list(p.body) or [], self._tenant_list(p.body) or []
        role = _optional(p.body, "role", str) if profiles else _text(p.body, "role", 20)
        if role == "admin":
            self._confirm(p)
        with p.db.transaction():
            u = Auth(p.db, p.user.name).add_user(name, key, role or "", tenants, profiles=profiles)
            self._notice(p.db, "", msg("notice_user_added", user=name, role=u.role, by=p.user.name))
        return {"ok": True, "name": name}

    def update_user(self, p: ApiRequest) -> Any:
        name = _path_ident(p.parts[0], USERNAME)
        _only(p.body, "role", "tenants", "profiles", "active", "password", "unlock", "current_password")
        role, key = _optional(p.body, "role", str), _optional(p.body, "password", str)
        active, unlock = _optional(p.body, "active", bool), _optional(p.body, "unlock", bool)
        tenants, profiles = self._tenant_list(p.body), self._profile_list(p.body)
        auth = Auth(p.db, p.user.name)
        before = auth.user(name)
        # becoming an administrator, or taking over one by setting their password
        becomes_admin = role == "admin" and before.role != "admin"
        if becomes_admin or (key is not None and before.role == "admin" and name != p.user.name):
            self._confirm(p)
        with p.db.transaction():
            auth.user(name)
            if any(x is not None for x in (role, tenants, active, profiles)):
                after = auth.update_user(name, role=role, tenants=tenants, active=active, profiles=profiles)
                by = p.user.name
                if after.profiles and after.profiles != before.profiles:
                    chosen = ", ".join(auth.profile(x).name for x in after.profiles)
                    self._notice(p.db, "", msg("notice_user_profile", user=name, profile=chosen, by=by))
                if after.role != before.role:
                    self._notice(p.db, "", msg("notice_user_role", user=name, role=after.role, by=by))
            if key is not None:
                auth.change_password(name, key)
            if unlock:
                self.attempts.forget(name)
                auth.forget_code_failures(name)
                p.db.audit_admin(p.user.name, "unlock", f"user:{name}")
        return {"ok": True}

    # --- access profiles -------------------------------------------------------------

    @staticmethod
    def _profile_data(auth: Auth, x: Profile) -> dict[str, Any]:
        users = auth.profile_users(x.id)
        return {"id": x.id, "name": x.name, "role": x.role, "tenants": list(x.tenants), "users": users}

    def profiles(self, p: ApiRequest) -> Any:
        auth = Auth(p.db)
        return {"profiles": [self._profile_data(auth, x) for x in auth.profiles()]}

    def add_profile(self, p: ApiRequest) -> Any:
        _only(p.body, "name", "role", "tenants")
        name, role = _text(p.body, "name", 200), _text(p.body, "role", 20)
        x = Auth(p.db, p.user.name).add_profile(name, role, self._tenant_list(p.body) or [])
        return {"ok": True, "id": x.id}

    def update_profile(self, p: ApiRequest) -> Any:
        ident = _path_ident(p.parts[0])
        _only(p.body, "name", "role", "tenants")
        name, role = _optional(p.body, "name", str), _optional(p.body, "role", str)
        tenants = self._tenant_list(p.body)
        auth = Auth(p.db, p.user.name)
        with p.db.transaction():
            before = auth.profile(ident)
            after = auth.update_profile(ident, name=name, role=role, tenants=tenants)
            users = auth.profile_users(ident)
            if users and (before.role, before.tenants) != (after.role, after.tenants):
                text = msg("notice_profile_changed", profile=after.name, by=p.user.name, users=", ".join(users))
                self._notice(p.db, "", text)
        return {"ok": True}

    def remove_profile(self, p: ApiRequest) -> Any:
        ident = _path_ident(p.parts[0])
        _only(p.body)
        Auth(p.db, p.user.name).remove_profile(ident)
        return {"ok": True}


def route_table() -> list[Route]:
    """The routes with no server behind them, for whoever documents or checks them."""
    api = Api.__new__(Api)
    api.paths = []
    api._register()
    return api.paths


# why a reviewer did not answer, when it says nothing about the network of the server
_ERRORS_FOR_ALL = ("llm_", "reviewer_")


def _panel_for_clients(panel: dict[str, Any] | None) -> dict[str, Any] | None:
    """The panel without what only an administrator needs: the names of the connections, and errors that may carry an
    internal host name."""
    if panel is None:
        return None

    def shown(r: Mapping[str, Any]) -> dict[str, Any]:
        error = r.get("error")
        if error and not str(error.get("code", "")).startswith(_ERRORS_FOR_ALL):
            error = item(msg("reviewer_no_answer"))
        return {**r, "connection": "", "error": error}

    writer = panel.get("writer")
    return {
        **panel,
        "reviewers": [shown(r) for r in panel.get("reviewers") or ()],
        "writer": shown(writer) if writer else None,
    }


def _without_connection(brief: dict[str, Any]) -> dict[str, Any]:
    return {**brief, "source": {**brief["source"], "connection": ""}}


def ip_of(headers: list[str], pair: str, behind_proxy: bool) -> str:
    """With a proxy, the address it has added (the last one). Without one, the header is worthless."""
    if behind_proxy and headers:
        last = ",".join(headers).rsplit(",", 1)[-1].strip()
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            pass
    return pair
