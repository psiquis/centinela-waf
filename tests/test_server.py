from __future__ import annotations

import contextlib
import http.client
import json
import logging
import re
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from oaw import api as api_module
from oaw import auth as auth_module
from oaw.auth import Auth
from oaw.cli import main
from oaw.config import load, read_secrets
from oaw.errors import ConfigError, OAWError
from oaw.inventory import Inventory, soc_config
from oaw.model import Rule
from oaw.notifications import ConsoleChannel, Remote
from oaw.server import Soc, _context, check_startup, prepare_demo, serve
from oaw.service import Core
from oaw.store import APPROVED, Store

PASSWORD = "a really long password"
SHOP, TENANTS = "a" * 32, "c" * 32
DATA = {"shifts": [], "signals": {}, "measurements": {}, "coverage": 1.0, "collateral_upper": 0.0, "reason": ""}


class Browser:
    def __init__(self, port: int, tls: ssl.SSLContext | None = None):
        self.port, self.tls, self.cookie = port, tls, ""

    def raw(
        self, method: str, path: str, body: bytes | None = None, hdr: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], str]:
        if self.tls:
            c: http.client.HTTPConnection = http.client.HTTPSConnection(
                "127.0.0.1", self.port, context=self.tls, timeout=60
            )
        else:
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        all_of = {"Cookie": self.cookie, **(hdr or {})}
        c.request(method, path, body, all_of)
        r = c.getresponse()
        text = r.read().decode()
        c.close()
        return r.status, dict(r.getheaders()), text

    def get(self, path: str, **hdr: str) -> tuple[int, Any]:
        status_code, _, text = self.raw("GET", path, hdr={k.replace("_", "-"): v for k, v in hdr.items()})
        return status_code, json.loads(text)

    def post(self, path: str, body: Any = None, **hdr: str) -> tuple[int, Any]:
        headers = {"X-OAW": "1", "Content-Type": "application/json"}
        headers |= {k.replace("_", "-"): v for k, v in hdr.items()}
        status_code, out, text = self.raw("POST", path, json.dumps(body or {}).encode(), headers)
        if "Set-Cookie" in out:
            self.cookie = out["Set-Cookie"].split(";")[0]
        return status_code, json.loads(text)

    def log_in(self, user: str, key: str) -> Browser:
        assert self.post("/api/login", {"user": user, "password": key})[0] == 200
        return self


class SetupSession:
    def __init__(self, soc: Soc, keys: dict[str, str], folder: Path):
        self.soc, self.keys, self.folder = soc, keys, folder
        self.port = soc.http.server_address[1]

    def nav(self, user: str = "") -> Browser:
        n = Browser(self.port)
        return n.log_in(user, self.keys[user]) if user else n

    def db(self) -> Store:
        return self.soc.api.live_cfg.open_one()


def wait(condition: Any, seconds: float = 90) -> Any:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if r := condition():
            return r
        time.sleep(0.1)
    raise AssertionError("no ha ocurrido a tiempo")


# --- the whole demo, shared by the reading and decision tests --------------------


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SetupSession]:
    folder = tmp_path_factory.mktemp("demo")
    path, tally, keys = prepare_demo(folder, by_window=60)
    soc = Soc(path, ("127.0.0.1", 0), account=tally)
    soc.start_up()
    m = SetupSession(soc, keys, folder)
    ana = m.nav("admin")

    def entries() -> bool:
        proposal_queue = ana.get("/api/queue")[1]["proposals"]
        return not soc.watcher.loading and {"acme/shop", "globex/blog"} <= {p["service"] for p in proposal_queue}

    try:
        wait(entries)
        yield m
    finally:
        soc.halt()


def de(nav: Browser, service: str) -> dict[str, Any]:
    return next(p for p in nav.get("/api/queue")[1]["proposals"] if p["service"] == service and p["with_rule"])


def test_full_walkthrough_in_the_demo(demo: SetupSession) -> None:
    admin, ana = demo.nav("admin"), demo.nav("ana")
    proposal_queue = admin.get("/api/queue")[1]["proposals"]
    assert {p["tenant"] for p in proposal_queue} == {"acme", "globex"}
    assert [p["priority"] for p in proposal_queue] == sorted(p["priority"] for p in proposal_queue)

    shop = de(ana, "acme/shop")
    assert shop["can_apply"] and shop["domain"] == "shop.example" and shop["tenant_name"] == "ACME"
    pid = shop["id"]
    assert ana.post(f"/api/proposals/{pid}/assign", {"user": "ana"}) == (200, {"ok": True, "assignee": "ana"})
    assert ana.post(f"/api/proposals/{pid}/note", {"text": "I will <b>look</b>"}) == (200, {"ok": True})
    status_code, r = ana.post(f"/api/proposals/{pid}/decide", {"action": "apply", "reason": "clearly a scanner"})
    assert (status_code, r["status"], r["applied"]) == (200, "approved", True) and r["expires"] > time.time()
    assert [x["ref"] for x in demo.soc.account.rules[SHOP]] == [f"oaw_{pid}"]

    detail = ana.get(f"/api/proposals/{pid}")[1]
    assert detail["rule"]["waf"] == "cloudflare" and detail["rule"]["body"] and detail["applied"]
    assert [(n["user"], n["text"]) for n in detail["notes"]] == [("ana", "I will <b>look</b>")]
    assert [x["action"] for x in detail["history"]] == ["assigned", "approved", "applying", "applied"]
    assert detail["can_decide"] and detail["assignable"] == ["ana"] and not detail["can_apply"]

    blog = de(admin, "globex/blog")
    assert blog["waf"] == "cloudflare" and not blog["can_apply"]
    detail = admin.get(f"/api/proposals/{blog['id']}")[1]
    assert "ip.src.asnum eq 64505" in detail["rule"]["body"]
    status_code, r = admin.post(f"/api/proposals/{blog['id']}/decide", {"action": "apply"})
    assert status_code == 422 and r["code"], r
    assert admin.post(f"/api/proposals/{blog['id']}/decide", {"action": "reject", "reason": "it is a backup"})[0] == 200
    assert not demo.soc.account.rules.get("b" * 32)


def test_without_session_everything_is_401(demo: SetupSession) -> None:
    n = demo.nav()
    for path in ("/api/session", "/api/queue", "/api/tenants", "/api/users", "/api/audit",
                 "/api/proposals/00000000", "/api/tenants/acme/connections", "/api/nothing", "/other"):  # fmt: skip
        assert n.get(path)[0] == 401, path
    for path in ("/api/logout", "/api/proposals/00000000/decide", "/api/tenants", "/api/users", "/"):
        assert n.post(path)[0] == 401, path
    for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        assert n.raw(method, "/api/queue", hdr={"X-OAW": "1"})[0] == 401
    n.cookie = "oaw_soc=inventada"
    assert n.get("/api/queue")[0] == 401
    status_code, r = demo.nav().get("/api/health")
    assert status_code == 200 and set(r) == {"ok", "watcher"}  # without a session: no figures, no tenant names


def test_page_and_headers(demo: SetupSession) -> None:
    n = demo.nav()
    status_code, hdr, html = n.raw("GET", "/")
    assert status_code == 200 and "Open Autonomous WAF" in html and "NONCE" not in html
    nonce = hdr["Content-Security-Policy"].split("script-src 'nonce-")[1].split("'")[0]
    assert "default-src 'none'" in hdr["Content-Security-Policy"] and len(nonce) >= 16
    assert n.raw("GET", "/")[1]["Content-Security-Policy"] != hdr["Content-Security-Policy"]
    for response in (hdr, n.raw("GET", "/api/queue")[1], n.raw("GET", "/api/health")[1]):
        assert response["Cache-Control"] == "no-store" and response["X-Frame-Options"] == "DENY"
        assert response["X-Content-Type-Options"] == "nosniff" and response["Referrer-Policy"] == "no-referrer"
    assert n.raw("HEAD", "/")[2] == ""
    status_code, hdr, text = n.raw("BREW", "/")
    assert (
        status_code == 501
        and json.loads(text) == {"error": "invalid request", "code": "invalid_request", "params": {}}
        and "X-Frame-Options" in hdr
    )


def test_cookie_and_logout(demo: SetupSession) -> None:
    n = demo.nav()
    body = json.dumps({"user": "ana", "password": demo.keys["ana"]}).encode()
    status_code, hdr, _ = n.raw("POST", "/api/login", body, {"X-OAW": "1", "Content-Type": "application/json"})
    assert status_code == 200 and "HttpOnly; SameSite=Strict; Path=/" in hdr["Set-Cookie"]
    assert "Secure" not in hdr["Set-Cookie"]
    n.cookie = hdr["Set-Cookie"].split(";")[0]
    token = n.cookie
    assert n.get("/api/session")[1]["user"] == "ana"
    assert n.post("/api/logout") == (200, {"ok": True})
    n.cookie = token
    assert n.get("/api/session")[0] == 401


def test_session_describes_what_is_allowed(demo: SetupSession) -> None:
    r = demo.nav("lucia").get("/api/session")[1]
    assert r["role"] == "read-only" and r["permissions"] == {"decide": False, "administer": False} and r["demo"]
    assert r["tenants"] == [{"id": "globex", "name": "Globex", "active": True, "decide": False}]
    assert "file" not in r["connection_types"] and r["wafs"]["aws"] == {"name": "AWS WAF", "direct": False}


def test_isolation_between_tenants(demo: SetupSession) -> None:
    ana, admin = demo.nav("ana"), demo.nav("admin")
    foreign = de(admin, "globex/blog")["id"]
    proposal_queue = ana.get("/api/queue")[1]["proposals"]
    assert proposal_queue and {p["tenant"] for p in proposal_queue} == {"acme"}
    assert ana.get("/api/queue?tenant=acme")[0] == 200
    for path in ("/api/queue?tenant=globex", "/api/queue?tenant=nobody", "/api/audit?tenant=globex",
                 f"/api/proposals/{foreign}", "/api/proposals/00000000"):  # fmt: skip
        assert ana.get(path)[0] == 404, path
    for action, body in (("decide", {"action": "reject"}), ("assign", {"user": "ana"}), ("note", {"text": "x"}),
                           ("decide", {"action": "delete", "extra": 1})):  # fmt: skip
        assert ana.post(f"/api/proposals/{foreign}/{action}", body)[0] == 404, action
        # nor does a read-only user find out that what belongs to others exists
        its_own = de(admin, "acme/shop")["id"]
        assert demo.nav("lucia").post(f"/api/proposals/{its_own}/{action}", body)[0] == 404
    assert [c["id"] for c in ana.get("/api/tenants")[1]["tenants"]] == ["acme"]
    audit = ana.get("/api/audit")[1]
    assert audit["administration"] == [] and {x["tenant"] for x in audit["decisions"]} <= {"acme"}
    assert admin.get("/api/queue?tenant=nobody")[0] == 404


def test_read_only_cannot_decide_and_analyst_cannot_administer(demo: SetupSession) -> None:
    lucia, ana = demo.nav("lucia"), demo.nav("ana")
    pid = de(lucia, "globex/blog")["id"]
    for action, body in (("decide", {"action": "approve"}), ("assign", {"user": None}), ("note", {"text": "x"})):
        assert lucia.post(f"/api/proposals/{pid}/{action}", body)[0] == 403
    detail = lucia.get(f"/api/proposals/{pid}")[1]
    assert not detail["can_decide"] and detail["assignable"] == []
    for path in ("/api/tenants", "/api/tenants/acme", "/api/tenants/globex", "/api/tenants/acme/connections",
                 "/api/tenants/acme/connections/cf", "/api/tenants/acme/connections/cf/test",
                 "/api/tenants/acme/zones", "/api/tenants/acme/services", "/api/tenants/acme/services/shop",
                 "/api/users", "/api/users/ana"):  # fmt: skip
        assert ana.post(path, {"active": False})[0] == 403, path
        assert lucia.post(path)[0] == 403
    assert ana.get("/api/users")[0] == 403 and ana.get("/api/tenants/acme/connections")[0] == 403
    tenants = ana.get("/api/tenants")[1]["tenants"]
    assert "config" not in tenants[0]["services"][0]


def test_tenant_health_and_filters(demo: SetupSession) -> None:
    admin = demo.nav("admin")
    tenants = {c["id"]: c for c in admin.get("/api/tenants")[1]["tenants"]}
    services = {s["name"]: s for c in tenants.values() for s in c["services"]}
    assert services["acme/shop"]["status"] in ("ok", "behind") and services["acme/shop"]["can_apply"]
    assert services["globex/blog"]["history_pct"] >= 99 and not services["globex/blog"]["can_apply"]
    assert services["globex/blog"]["config"]["waf"] == "cloudflare"
    one = admin.get("/api/queue?priority=1&tenant=acme&status=approved")[1]["proposals"]
    assert all(p["priority"] == 1 and p["status"] == "approved" for p in one)
    for bad_one in ("priority=9", "priority=x", "status=other"):
        assert admin.get(f"/api/queue?{bad_one}")[0] == 400
    assert admin.get("/api/audit?since=yesterday")[0] == 400
    empty_one = admin.get("/api/audit?since=4000000000")[1]
    assert (empty_one["decisions"], empty_one["administration"], empty_one["total_decisions"]) == ([], [], 0)
    additions = admin.get("/api/audit?tenant=acme")[1]["administration"]
    assert {x["object"] for x in additions} >= {"tenant:acme", "connection:acme/cf", "service:acme/shop"}
    assert not any("globex" in x["object"] for x in additions)


def test_requirements_to_change_anything(demo: SetupSession) -> None:
    ana = demo.nav("ana")
    path = f"/api/proposals/{de(ana, 'acme/shop')['id']}/note"
    json_ = {"X-OAW": "1", "Content-Type": "application/json"}
    assert ana.raw("POST", path, b"{}", {"Content-Type": "application/json"})[0] == 403
    assert ana.raw("POST", path, b"{}", {"X-OAW": "1", "Content-Type": "text/plain"})[0] == 415
    assert ana.raw("POST", path, b" " * 200_001, json_)[0] == 413
    for bad_value in (b"[]", b'"x"', b"{", b'{"texto": NaN}', b'{"texto": "\\ud800"}', b"[" * 100_000, b"\xff"):
        assert ana.raw("POST", path, bad_value, json_)[0] == 400, bad_value[:20]
    assert ana.raw("PUT", path, b"{}", json_)[0] == 405
    assert ana.raw("POST", path, b"{}", {**json_, "Content-Length": "-1"})[0] == 400
    assert ana.post(path, {"text": "a" * 2001})[0] == 422
    assert ana.post(path, {"text": 5})[0] == 422
    assert ana.post(path.replace("note", "decide"), {"action": "approve", "reason": "a" * 501})[0] == 422
    assert ana.post(path.replace("note", "assign"), {})[0] == 422
    ghost = ana.post(path.replace("note", "assign"), {"user": "nobody"})
    external = ana.post(path.replace("note", "assign"), {"user": "lucia"})
    assert ghost == external and ghost[0] == 422


def test_identifiers_in_the_url(demo: SetupSession) -> None:
    admin = demo.nav("admin")
    for path in ("/api/proposals/..%2f..", "/api/proposals/1'%20OR%201=1", "/api/tenants/A/connections",
                 "/api/tenants/..%2fx/connections", "/api/tenants/local/connections"):  # fmt: skip
        assert admin.get(path)[0] == 404, path
    assert admin.post("/api/users/%27%3B--", {"active": False})[0] == 404


@pytest.mark.parametrize("host", ["malo.example", "127.0.0.1", "127.0.0.1:1", ""])
def test_foreign_host(demo: SetupSession, host: str) -> None:
    n = demo.nav()
    body = json.dumps({"user": "ana", "password": demo.keys["ana"]}).encode()
    hdr = {"Host": host, "X-OAW": "1", "Content-Type": "application/json"}
    for method, path, data in (("GET", "/", None), ("GET", "/api/health", None), ("POST", "/api/login", body)):
        status_code, out, _ = n.raw(method, path, data, hdr)
        assert status_code == 403 and "Set-Cookie" not in out


# --- a small server of its own for the tests that change things ------------------


def set_up(tmp_path: Path, *, extra: str = "", start_up: bool = False, **options: Any) -> SetupSession:
    path = tmp_path / "oaw.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/soc.db"\nnetwork = {{ allowed = ["127.0.0.1"] }}\n{extra}')
    soc = Soc(path, ("127.0.0.1", 0), **options)
    if start_up:
        soc.start_up()
    else:
        soc._thread.start()
    db = soc.api.live_cfg.open_one()
    inv, auth = Inventory(db), Auth(db)
    inv.add_tenant("acme", "ACME")
    auth.add_user("admin", PASSWORD, "admin")
    auth.add_user("ana", PASSWORD, "analyst", ["acme"])
    db.close()
    return SetupSession(soc, {"admin": PASSWORD, "ana": PASSWORD}, tmp_path)


@pytest.fixture
def soc(tmp_path: Path) -> Iterator[SetupSession]:
    m = set_up(tmp_path)
    yield m
    m.soc.halt()


SPLUNK = {"id": "siem", "type": "splunk", "data": {"url": "https://siem.example.com"}, "secret": "very-secret-token"}


def test_changing_the_address_requires_the_secret(soc: SetupSession, monkeypatch: Any) -> None:
    admin = soc.nav("admin")
    path, env = "/api/tenants/acme/connections", soc.folder / "secrets.env"
    assert admin.post(path, {**SPLUNK, "secret": None})[0] == 422
    assert admin.post(path, SPLUNK) == (200, {"ok": True, "id": "siem"})
    status_code, r = admin.get(path)
    assert r["connections"] == [{"id": "siem", "type": "splunk", "data": {"url": "https://siem.example.com"},
                                "active": True, "has_secret": True, "services": [],
                                 "check": {"state": "unverified", "date": None}}]  # fmt: skip
    assert "very-secret-token" not in json.dumps(r) and "OAW_SECRET_" not in json.dumps(r)

    for data in (
        {"url": "https://other.example"},
        {"url": "https://siem.example.com", "allow_http": True},
    ):
        status_code, r = admin.post(f"{path}/siem", {"data": data})
        assert status_code == 422 and "secret" in r["error"]
    assert admin.get(path)[1]["connections"][0]["data"] == {"url": "https://siem.example.com"}
    assert admin.post(f"{path}/siem", {"data": {"url": "https://siem.example.com", "wait": 30}})[0] == 200
    assert read_secrets(env.with_name("oaw.toml"))["OAW_SECRET_ACME_SIEM"] == "very-secret-token"

    new = {"data": {"url": "https://other.example"}, "secret": "other-secret-token"}
    assert admin.post(f"{path}/siem", new)[0] == 200
    assert "OAW_SECRET_ACME_SIEM=other-secret-token" in env.read_text() and env.stat().st_mode & 0o077 == 0
    assert admin.post(f"{path}/siem", {"secret": " "})[0] == 422
    assert admin.post(f"{path}/siem", {"secret": "a\nb"})[0] == 422
    assert admin.post(f"{path}/siem", {"active": False})[0] == 200

    # if the variable comes from the environment, the web cannot send it elsewhere
    monkeypatch.setenv("OAW_SECRET_ACME_SIEM", "from-env-123")
    status_code, r = admin.post(f"{path}/siem", new | {"data": {"url": "https://malo.example"}})
    assert status_code == 422 and "env" in r["error"] and "from-env-123" not in r["error"]


def test_server_files(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    path = "/api/tenants/acme/connections"
    status_code, r = admin.post(path, {"id": "f", "type": "file", "data": {"path": "/etc/passwd"}})
    assert status_code == 422 and "file" in r["error"]
    db = soc.db()
    Inventory(db).add_connection("acme", "old", "file", {"path": "/var/log/waf.jsonl"})
    db.close()
    assert admin.get(path)[1]["connections"][0]["data"] == {"path": "waf.jsonl"}
    assert admin.post(f"{path}/old", {"data": {"path": "/etc/passwd"}})[0] == 422
    status_code, r = admin.post(f"{path}/old/test")
    assert status_code == 422 and "/var" not in r["error"]

    (soc.folder / "ca").mkdir()
    (soc.folder / "ca" / "mala.pem").write_text("not a certificate")
    certificate(soc.folder / "ca", "buena.pem", "buena.key")
    (soc.folder / "outside.pem").write_bytes((soc.folder / "ca" / "buena.pem").read_bytes())
    having = {**SPLUNK, "data": {"url": "https://siem.example.com"}}
    for ca in ("../outside.pem", str(soc.folder / "outside.pem"), "/etc/passwd", "..", "not-there.pem", "mala.pem", 5):
        status_code, r = admin.post(path, {**having, "data": {**having["data"], "ca": ca}})
        assert status_code == 422 and str(soc.folder) not in r["error"], ca
    assert admin.post(path, {**having, "data": {**having["data"], "ca": "buena.pem"}})[0] == 200
    data = next(c for c in admin.get(path)[1]["connections"] if c["id"] == "siem")["data"]
    assert data["ca"] == "buena.pem"
    assert admin.post(f"{path}/siem", {"data": data})[0] == 200  # the same value is not a change of destination
    status_code, r = admin.post(f"{path}/siem", {"data": {"url": data["url"]}})
    assert status_code == 422 and "secret" in r["error"]


def certificate(folder: Path, cert: str, key: str) -> None:
    order = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1", "-out", str(folder / cert), "-keyout", str(folder / key)]  # fmt: skip
    subprocess.run(order, check=True, capture_output=True)


def test_full_onboarding_and_audit(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    notifications = [{"type": "slack", "url": "https://hooks.example/T0/hook-secret", "signature": "signing-key"}]
    new_entry = {"id": "new", "name": "New tenant", "contact": "x@new.example", "use_llm": False}
    assert admin.post("/api/tenants", new_entry | {"notifications": notifications}) == (200, {"ok": True, "id": "new"})
    assert admin.post("/api/tenants", new_entry)[0] == 422
    assert admin.post("/api/tenants", {"id": "Bad", "name": "x"})[0] == 422
    assert admin.post("/api/tenants", {"id": "other", "name": "x", "use_llm": "no"})[0] == 422
    assert admin.post("/api/tenants", {"id": "other", "name": "x" * 101})[0] == 422
    assert admin.post("/api/tenants/nobody", {"name": "x"})[0] == 404

    connections = "/api/tenants/new/connections"
    assert admin.post(connections, SPLUNK)[0] == 200
    service = {"id": "web", "waf": "akamai", "connection": "siem", "domain": "www.new.example",
                "source": {"query": "search index=waf"}}  # fmt: skip
    for bad_value in ({"waf": "x"}, {"connection": "nothing"}, {"connection": "../x"}, {"domain": "a" * 254},
                 {"source": {"query": "search a", "url": "https://evil.example"}}, {"made_up": 1}):  # fmt: skip
        assert admin.post("/api/tenants/new/services", service | bad_value)[0] in (404, 422), bad_value
    assert admin.post("/api/tenants/new/services", service) == (
        200,
        {"ok": True, "id": "web", "name": "new/web", "warnings": []},
    )
    assert admin.post("/api/tenants/new/services/web", {"window_minutes": 15})[0] == 200
    assert admin.post("/api/tenants/new/services/web", {"window_minutes": 7})[0] == 422
    assert admin.post(f"{connections}/siem", {"active": False})[0] == 422  # a service uses it
    assert admin.post("/api/tenants/new/services/web", {"active": False})[0] == 200
    assert admin.post("/api/tenants/new", {"active": False})[0] == 200

    user = {"name": "leo@soc", "password": "another really long one", "role": "read-only", "tenants": ["new"]}
    assert admin.post("/api/users", user) == (200, {"ok": True, "name": "leo@soc"})
    assert admin.post("/api/users", user)[0] == 422
    assert admin.post("/api/users", user | {"name": "b", "password": "short"})[0] == 422
    assert admin.post("/api/users", user | {"name": "b", "tenants": [1]})[0] == 422
    assert admin.post("/api/users/leo%40soc", {"role": "analyst", "password": "password already changed"})[0] == 200
    assert admin.post("/api/users/leo%40soc", {"active": False})[0] == 200
    assert admin.post("/api/users/nobody", {"active": False})[0] == 404
    leo = next(u for u in admin.get("/api/users")[1]["users"] if u["name"] == "leo@soc")
    assert leo == {"name": "leo@soc", "role": "analyst", "tenants": ["new"], "active": False, "profiles": [], "read_only": [],
                   "locked": False, "locked_until": None}  # fmt: skip

    record = admin.get("/api/audit")[1]["administration"]
    done_items = {(x["action"], x["object"]) for x in record if x["user"] == "admin"}
    assert done_items >= {
        ("add", "tenant:new"), ("add", "connection:new/siem"), ("add", "service:new/web"),
        ("change", "service:new/web"), ("remove", "service:new/web"), ("remove", "tenant:new"),
        ("add", "user:leo@soc"), ("password_change", "user:leo@soc"), ("remove", "user:leo@soc"),
    }  # fmt: skip
    # First the WAL and then the database: SQLite may delete the WAL (and the -shm, without data) in between.
    disk = b""
    for name in ("soc.db-wal", "soc.db"):
        with contextlib.suppress(FileNotFoundError):
            disk += (soc.folder / name).read_bytes()
    raw = json.dumps(record) + disk.decode("latin-1")
    for secret in ("very-secret-token", "hook-secret", "signing-key", "password already changed"):
        assert secret not in raw


def test_failed_change_leaves_nothing(soc: SetupSession, monkeypatch: Any, caplog: Any) -> None:
    # mounted while running: the traceback in the log shows lines of code, not values
    message = "-".join(["/ruta/privada", "no", "must", "logout"])

    def breaks(*_: Any) -> None:
        raise OSError(message)

    monkeypatch.setattr(api_module, "write_secret", breaks)
    admin = soc.nav("admin")
    status_code, r = admin.post("/api/tenants/acme/connections", SPLUNK)
    assert (status_code, r) == (500, {"error": "internal error", "code": "internal_error", "params": {}})
    assert "OSError" in caplog.text and message not in caplog.text
    assert admin.get("/api/tenants/acme/connections")[1] == {"connections": []}
    assert not [x for x in admin.get("/api/audit")[1]["administration"] if x["object"].startswith("connection")]


def test_server_secrets_are_not_overwritten(tmp_path: Path) -> None:
    m = set_up(tmp_path, extra='[cloudflare]\nsecret_env = "OAW_SECRET_ACME_CF"\n')
    try:
        having = {"id": "cf", "type": "cloudflare", "secret": "token-cf-123"}
        status_code, r = m.nav("admin").post("/api/tenants/acme/connections", having)
        assert status_code == 422 and "of the server itself" in r["error"]
    finally:
        m.soc.halt()


def test_connection_test_and_zones(soc: SetupSession, server: Any) -> None:
    admin = soc.nav("admin")
    base = "/api/tenants/acme"
    server.responds = lambda p: (200, {"result": [{"id": SHOP, "name": "a.example", "plan": None}]})
    cf = {"id": "cf", "type": "cloudflare", "data": {"url": server.url}, "secret": "token-cf-123"}
    assert admin.post(f"{base}/connections", cf)[0] == 200
    status_code, r = admin.post(f"{base}/zones", {"connection": "cf"})
    assert r == {"zones": [{"id": SHOP, "name": "a.example", "plan": "free"}]}
    assert admin.post(f"{base}/connections/cf/test") == (200, {"ok": True, "zones": 1})
    # whatever the other server answers does not bring the token back to the screen
    server.responds = lambda p: (200, {"errors": [{"message": "bad token-cf-123"}]})
    config = {"waf": "cloudflare", "zone": SHOP}
    status_code, r = admin.post(f"{base}/connections/cf/test", {"config": config})
    assert status_code == 502 and "token-cf-123" not in r["error"] and "server log" in r["error"]

    server.responds = lambda p: (200, {"result": {"ip": "1", "method": "GET", "path": "/", "status": 200}})
    splunk = {"id": "s", "type": "splunk", "data": {"url": server.url}, "secret": "tok-splunk-1"}
    assert admin.post(f"{base}/connections", splunk)[0] == 200
    assert admin.post(f"{base}/connections/s/test")[0] == 422
    config = {"waf": "aws", "source": {"query": "search index=waf"}}
    status_code, r = admin.post(f"{base}/connections/s/test", {"config": config})
    assert (status_code, r["requests"], r["unreadable"], r["minutes"]) == (200, 1, 0, 10)
    assert admin.post(f"{base}/services", {"id": "web", "connection": "s", **config})[0] == 200
    assert admin.post(f"{base}/connections/s/test", {"service": "web"})[0] == 200
    assert admin.post(f"{base}/connections/s/test")[0] == 200
    assert admin.post(f"{base}/zones", {"connection": "s"})[0] == 422
    assert admin.post(f"{base}/zones", {"connection": "nothing"})[0] == 404


def test_last_admin(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    for change in ({"active": False}, {"role": "read-only"}):
        status_code, r = admin.post("/api/users/admin", change)
        assert status_code == 422 and "last active administrator" in r["error"]
    db = soc.db()
    with pytest.raises(OAWError, match="last"):
        Auth(db).disable("admin")
    db.close()
    assert admin.post("/api/users/ana", {"role": "admin", "current_password": PASSWORD})[0] == 200
    assert admin.post("/api/users/admin", {"role": "read-only"})[0] == 200
    assert admin.get("/api/users")[0] == 403


def test_identical_response_delay_and_unlock(soc: SetupSession, clock: Any) -> None:
    """The wait after the fifth failure is two seconds. With the clock of the server stopped it has not passed,
    however long the machine takes over each request; and it does pass when the test says so."""
    n = soc.nav()
    bad_one = {"password": "mala mala mala"}
    exists_ = n.post("/api/login", bad_one | {"user": "ana"})
    assert (
        exists_
        == n.post("/api/login", bad_one | {"user": "nobody"})
        == (401, {"error": "wrong user or password", "code": "bad_credentials", "params": {}})
    )
    assert n.post("/api/login", {"user": "ana"})[0] == 422
    for _ in range(4):
        n.post("/api/login", bad_one | {"user": "ana"})
    assert n.post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 429  # has to wait
    admin = soc.nav("admin")  # same address, another user: no delay for them
    ana = next(u for u in admin.get("/api/users")[1]["users"] if u["name"] == "ana")
    assert ana["locked"] and ana["locked_until"] > clock.time()
    assert admin.post("/api/users/ana", {"unlock": True})[0] == 200
    assert n.post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 200
    # and without an administrator the wait ends by itself
    for _ in range(5):
        n.post("/api/login", bad_one | {"user": "ana"})
    assert n.post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 429
    clock.advance(3)
    assert n.post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 200


def test_rate_limit_by_ip(soc: SetupSession, clock: Any) -> None:
    n = soc.nav()
    for i in range(5):
        # without --behind-proxy, the header does not change who it is
        hdr = {"X_Forwarded_For": f"10.0.0.{i}"}
        assert n.post("/api/login", {"user": "u", "password": "x"}, **hdr)[0] == 401
    status_code, r = n.post("/api/login", {"user": "u", "password": "x"}, X_Forwarded_For="10.9.9.9")
    assert status_code == 429 and "wait" in r["error"]
    # the failures of others from the same address do not lock out whoever gets it right
    assert n.post("/api/login", {"user": "admin", "password": PASSWORD})[0] == 200


def test_behind_proxy(tmp_path: Path, clock: Any) -> None:
    m = set_up(tmp_path, proxy=True, names=["soc.example.com"])
    try:
        n = m.nav()
        since = {"X_Forwarded_For": "6.6.6.6, 10.0.0.1"}
        for _ in range(5):
            assert n.post("/api/login", {"user": "x", "password": "x"}, **since)[0] == 401
        # the last hop counts: what comes before can be written by anyone
        assert n.post("/api/login", {"user": "x", "password": "x"}, X_Forwarded_For="7.7.7.7, 10.0.0.1")[0] == 429
        data = {"user": "admin", "password": PASSWORD}
        hdr = {"Host": "soc.example.com", "X-Forwarded-For": "10.0.0.2", "X-OAW": "1",
               "Content-Type": "application/json"}  # fmt: skip
        status_code, out, _ = n.raw("POST", "/api/login", json.dumps(data).encode(), hdr)
        assert status_code == 200 and out["Set-Cookie"].endswith("; Secure")
        assert n.raw("GET", "/", hdr={"Host": "other.example.com"})[0] == 403
    finally:
        m.soc.halt()


def test_at_most_two_password_hashes_at_once(monkeypatch: Any) -> None:
    inside, maximum, lock = [0], [0], threading.Lock()

    def slow(*_: Any, **__: Any) -> bytes:
        with lock:
            inside[0] += 1
            maximum[0] = max(maximum[0], inside[0])
        time.sleep(0.05)
        with lock:
            inside[0] -= 1
        return b"x"

    monkeypatch.setattr(auth_module.hashlib, "scrypt", slow)
    thread_list = [threading.Thread(target=auth_module._scrypt, args=("c", b"s", 2, 1, 1)) for _ in range(8)]
    for h in thread_list:
        h.start()
    for h in thread_list:
        h.join()
    assert maximum[0] == 2


def test_unexpected_error_reveals_nothing(soc: SetupSession, monkeypatch: Any, caplog: Any) -> None:
    message = "-".join(["/ruta/privada", "no", "must", "logout"])

    def breaks(*_: Any, **__: Any) -> Any:
        raise RuntimeError(message)

    ana = soc.nav("ana")
    monkeypatch.setattr(Store, "proposal_queue", breaks)
    with caplog.at_level(logging.ERROR):
        assert ana.get("/api/queue") == (500, {"error": "internal error", "code": "internal_error", "params": {}})
    assert "RuntimeError" in caplog.text and message not in caplog.text


def test_channel_failure_shows_in_health_and_is_not_repeated(soc: SetupSession, monkeypatch: Any) -> None:
    admin = soc.nav("admin")
    notifications = [
        {"type": "webhook", "url": "https://good.example/x"},
        {"type": "slack", "url": "https://evil.example/hook-secret"},
    ]
    assert admin.post("/api/tenants/acme", {"notifications": notifications})[0] == 200
    assert admin.post("/api/tenants/acme", {"notifications": [{"type": "teams"}]})[0] == 422
    assert admin.post("/api/tenants/acme", {"notifications": [{"type": "slack", "allow_http": True}]})[0] == 422
    assert (
        admin.post("/api/tenants/acme", {"notifications": [{"type": "slack", "url": "http://x.example/s"}]})[0] == 422
    )
    assert admin.post("/api/tenants/acme", {"notifications": [{"type": "slack", "url_env": "X"}]})[0] == 422
    assert admin.post("/api/tenants/acme", {"notifications": [{"type": "slack", "url": "https://[x"}]})[0] == 422
    # without touching the url, it is kept
    assert admin.post("/api/tenants/acme", {"notifications": [{"type": "slack"}, {"type": "webhook"}]})[0] == 200
    tenant = admin.get("/api/tenants")[1]["tenants"][0]
    assert [(a["type"], a["configured"]) for a in tenant["notifications"]] == [("slack", True), ("webhook", True)]
    assert tenant["health"] == {"ok": True, "notifications": []}
    assert "hook-secret" not in json.dumps(tenant)

    sent_items: list[str] = []

    def send(self: Remote, p: Any, rule: Any) -> None:
        if self.kind == "slack" and "slack" not in sent_items:
            sent_items.append("slack")
            raise OAWError("evil.example answered 500")
        sent_items.append(self.kind)

    monkeypatch.setattr(Remote, "send", send)
    monkeypatch.setattr(ConsoleChannel, "send", lambda *_: sent_items.append("console"))
    db = soc.db()
    db.create_proposal("acme/web", 600, "without_rule", "f", None, DATA, tenant="acme")
    inv = Inventory(db)
    inv.add_connection("acme", "logs", "file", {"path": "x"})
    inv.add_service("acme", "web", {"connection": "logs", "waf": "aws"})

    def core() -> Core:
        cfg, env = soc.soc.api.live_cfg.read(db)
        return Core(cfg, env, store=db)

    assert core().notify_pending() == 1 and sent_items == ["console", "slack", "webhook"]
    health = admin.get("/api/tenants")[1]["tenants"][0]["health"]
    assert (
        not health["ok"]
        and health["notifications"][0]["type"] == "slack"
        and "500" in health["notifications"][0]["error"]
    )
    visto = soc.nav("ana").get("/api/tenants")[1]["tenants"][0]["health"]["notifications"]
    assert visto[0]["error"] == "the notification is not being delivered"

    sent_items.clear()
    sent_items.append("slack")
    assert core().notify_pending() == 0 and sent_items == ["slack", "slack"]  # only the missing one
    assert admin.get("/api/tenants")[1]["tenants"][0]["health"]["notifications"] == []
    db.close()

    # a bad configuration also shows, even if there is nothing to send
    env = soc.folder / "secrets.env"
    env.write_text("\n".join(x for x in env.read_text().split("\n") if "SLACK" not in x))
    health = admin.get("/api/tenants")[1]["tenants"][0]["health"]
    assert [a["type"] for a in health["notifications"]] == ["slack"]


def test_approved_before_notifying_and_expiry(tmp_path: Path, monkeypatch: Any) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/c.db"\n')
    db = Store(tmp_path / "c.db")
    inv = Inventory(db)
    inv.add_tenant("acme", "ACME")
    inv.add_connection("acme", "logs", "file", {"path": "x"})
    inv.add_service("acme", "web", {"connection": "logs", "waf": "aws"})
    sent_items: list[tuple[str, bool]] = []
    monkeypatch.setattr(ConsoleChannel, "send", lambda _, p, rule: sent_items.append((p["status"], rule is not None)))
    c = Core(soc_config(load(path), db), {}, store=db)
    rule = Rule.of({"asn": 64500})
    a = db.create_proposal("acme/web", 600, "with_rule", "f", rule, DATA, tenant="acme")
    b = db.create_proposal("acme/web", 600, "with_rule", "g", rule, DATA, tenant="acme")
    db.review(a, APPROVED, "ana", "", 100)
    db.review(b, "rejected", "ana", "")
    assert c.notify_pending() == 0 and sent_items == [("approved", True)]
    assert db.expire_approved(200) == [a] and c.notify_pending() == 0
    assert sent_items[-1] == ("expired", False)


def test_watcher_loads_history_outside_the_request(tmp_path: Path, server: Any) -> None:
    requested_ones: list[str] = []
    server.responds = lambda p: requested_ones.append(p["path"]) or (400, {})
    m = set_up(tmp_path, start_up=True)
    try:
        admin = m.nav("admin")
        assert m.soc.watcher.alive()
        splunk = {"id": "s", "type": "splunk", "data": {"url": server.url}, "secret": "tok-splunk-1"}
        assert admin.post("/api/tenants/acme/connections", splunk)[0] == 200
        new = {"id": "web", "connection": "s", "waf": "aws", "source": {"query": "search index=waf"}}
        assert admin.post("/api/tenants/acme/services", new)[0] == 200

        def service() -> Any:
            s = admin.get("/api/tenants")[1]["tenants"][0]["services"][0]
            return s if s["status"] == "error" else None

        s = wait(service, 20)
        assert "400" in s["error"] and requested_ones
        assert (
            m.nav("ana")
            .get("/api/tenants")[1]["tenants"][0]["services"][0]["error"]
            .startswith("it is not being watched")
        )
        assert m.nav().get("/api/health") == (200, {"ok": False, "watcher": True})
        health = m.nav("ana").get("/api/health")[1]
        assert [x["name"] for x in health["services"]] == ["acme/web"] and health["services_with_error"] == 1
    finally:
        m.soc.halt()
    assert not m.soc.watcher.alive()


def test_my_password(soc: SetupSession) -> None:
    ana, other = soc.nav("ana"), soc.nav("ana")
    new_value = "my new and long password"
    assert soc.nav().post("/api/my-password", {"current": PASSWORD, "new": new_value})[0] == 401
    status_code, r = ana.post("/api/my-password", {"current": "this is not the one", "new": new_value})
    assert status_code == 422 and "current" in r["error"]
    status_code, r = ana.post("/api/my-password", {"current": PASSWORD, "new": "short"})
    assert status_code == 422 and "12" in r["error"]
    assert ana.post("/api/my-password", {"current": PASSWORD, "new": new_value, "user": "admin"})[0] == 422
    assert other.get("/api/session")[0] == 200

    assert ana.post("/api/my-password", {"current": PASSWORD, "new": new_value}) == (200, {"ok": True})
    assert ana.get("/api/session")[0] == 200 and other.get("/api/session")[0] == 401
    assert soc.nav().post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 401
    assert soc.nav().post("/api/login", {"user": "ana", "password": new_value})[0] == 200
    assert soc.nav("admin").get("/api/session")[0] == 200
    record = soc.nav("admin").get("/api/audit")[1]["administration"]
    assert ("ana", "password_change", "user:ana") in {(x["user"], x["action"], x["object"]) for x in record}
    assert new_value not in json.dumps(record)


def test_my_password_counts_towards_lockout(soc: SetupSession) -> None:
    ana = soc.nav("ana")
    for _ in range(5):
        assert ana.post("/api/my-password", {"current": "really wrong", "new": "another really long one"})[0] == 422
    assert ana.post("/api/my-password", {"current": PASSWORD, "new": "another really long one"})[0] == 429


def test_server_does_not_print_alerts(tmp_path: Path, capsys: Any) -> None:
    db = Store(tmp_path / "s.db")
    Inventory(db).add_tenant("acme", "ACME", notifications=[{"type": "console"}])
    base = load_soc(tmp_path)
    cfg = soc_config(base, db)
    db.create_proposal("acme/web", 0, "without_rule", "[]", None, DATA | {"reason": "test"}, tenant="acme")
    pid = db.proposals()[0]["id"]
    assert Core(cfg, {}, store=db, console=False)._channels_for("acme") == []
    assert Core(cfg, {}, store=db, console=False)._deliver(db.proposal(pid), set())
    assert capsys.readouterr().out == ""
    assert len(Core(cfg, {}, store=db)._channels_for("acme")) == 2
    db.close()


def test_page_has_nothing_inline() -> None:
    html = resources.files("oaw").joinpath("soc.html").read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in html, forbidden
    assert not re.search(r"""\sstyle\s*=\s*["']""", html)
    assert not re.search(r"""\son[a-z]+\s*=\s*["']""", html)
    assert html.count('nonce="NONCE"') == 2


def test_served_page_is_the_panel(demo: SetupSession) -> None:
    _, hdr, html = demo.nav().raw("GET", "/")
    nonce = hdr["Content-Security-Policy"].split("script-src 'nonce-")[1].split("'")[0]
    assert "NONCE" not in html and html.count(f'nonce="{nonce}"') == 2
    assert "My account" in html


# --- startup ----------------------------------------------------------------------


@pytest.mark.parametrize(("host", "cert", "names", "text"), [
    ("0.0.0.0", None, ["soc.example.com"], "clear text"), ("10.0.0.5", None, [], "clear text"),
    ("soc.example.com", None, [], "clear text"), ("::", None, [], "clear text"),
    ("127.0.0.1", "c.pem", [], "together"), ("127.0.0.1", None, ["http://x/"], "only the name"),
])  # fmt: skip
def test_startup_rejected(host: str, cert: str | None, names: list[str], text: str) -> None:
    with pytest.raises(ConfigError, match=text):
        check_startup(host, cert, None, names, False)


def test_startup_accepted() -> None:
    for host in ("127.0.0.1", "::1", "localhost"):
        check_startup(host, None, None, [], False)
    check_startup("0.0.0.0", "c", "k", ["soc.example.com"], False)
    check_startup("10.0.0.5", None, None, [], True)
    with pytest.raises(ConfigError, match="--name"):
        check_startup("0.0.0.0", None, None, [], True)


def test_cli_server(tmp_path: Path, capsys: Any) -> None:
    local = tmp_path / "local.toml"
    local.write_text('[services.t]\nwaf = "aws"\n[services.t.source]\ntype = "file"\npath = "x"\n')
    soc = tmp_path / "soc.toml"
    soc.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\n')
    for argv, text in (
        (["-c", str(soc), "server", "--listen", "0.0.0.0:0"], "clear text"),
        (["-c", str(soc), "server", "--listen", "8765"], "address:port"),
        (["-c", str(local), "server", "--listen", "127.0.0.1:0"], "SOC mode"),
        (["-c", str(soc), "server", "--cert", "no", "--key", "no"], "certificate"),
    ):
        assert main(argv) == 2
        assert text in capsys.readouterr().err


@pytest.mark.parametrize("demo_", [True, False])
def test_serves_and_stops_gracefully(tmp_path: Path, capsys: Any, monkeypatch: Any, demo_: bool) -> None:
    seen_items: list[Soc] = []
    original = Soc.start_up

    def start_up(self: Soc) -> None:
        seen_items.append(self)
        original(self)

    monkeypatch.setattr(Soc, "start_up", start_up)
    monkeypatch.setattr("oaw.server._wait_end", lambda: None)
    path = tmp_path / "soc.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\n')
    assert serve(path, "127.0.0.1:0", demo=demo_) == 0
    output = capsys.readouterr().out
    assert "http://127.0.0.1:" in output and ("lucia" in output) is demo_
    assert not seen_items[0].watcher.alive()


def test_with_tls(tmp_path: Path) -> None:
    certificate(tmp_path, "s.pem", "s.key")
    m = set_up(tmp_path, tls=_context(str(tmp_path / "s.pem"), str(tmp_path / "s.key")))
    try:
        n = Browser(m.port, ssl.create_default_context(cafile=str(tmp_path / "s.pem")))
        body = json.dumps({"user": "admin", "password": PASSWORD}).encode()
        hdr = {"X-OAW": "1", "Content-Type": "application/json"}
        status_code, out, _ = n.raw("POST", "/api/login", body, hdr)
        assert status_code == 200 and out["Set-Cookie"].endswith("; Secure")
        with pytest.raises((OSError, http.client.HTTPException)):
            Browser(m.port).get("/api/health")
        assert n.raw("GET", "/")[0] == 200
    finally:
        m.soc.halt()


def load_soc(folder: Path) -> Any:
    path = folder / "c.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{folder}/s.db"\n')
    return load(path, {})


def test_check_continues_when_one_fails(tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/c.db"\n')
    now = 1_800_000_000 // 600 * 600
    monkeypatch.setattr(time, "time", lambda: now + 1.0)  # without depending on the real clock
    rows = [{"time": now - 600, "ip": "1", "method": "GET", "path": "/", "status": 200}]
    (tmp_path / "good.jsonl").write_text(json.dumps(rows[0]))
    db = Store(tmp_path / "c.db")
    inv = Inventory(db)
    for tenant, file_path in (("acme", "not-there"), ("globex", "good.jsonl")):
        inv.add_tenant(tenant, tenant)
        inv.add_connection(tenant, "logs", "file", {"path": str(tmp_path / file_path)})
        inv.add_service(tenant, "web", {"connection": "logs", "waf": "aws", "delay_minutes": 0})
    db.close()
    assert main(["-c", str(path), "check"]) == 1
    output = capsys.readouterr().out
    assert "acme/web: FAIL" in output and "globex/web: 1 requests" in output and "All set" not in output


def test_rejecting_requires_a_reason(soc: SetupSession) -> None:
    ana = soc.nav("ana")
    db = soc.db()
    pid = db.create_proposal("acme/web", 600, "without_rule", "f", None, DATA, tenant="acme")
    for body in (
        {"action": "reject"},
        {"action": "reject", "reason": ""},
        {"action": "reject", "reason": "  "},
    ):
        assert ana.post(f"/api/proposals/{pid}/decide", body) == (
            422,
            {"error": "Write the reason for the rejection.", "code": "write_rejection_reason", "params": {}},
        )
    assert db.proposal(pid)["status"] == "pending"
    assert ana.post(f"/api/proposals/{pid}/decide", {"action": "reject", "reason": "it is a backup"})[0] == 200
    db.close()


def test_errors_carry_no_internal_names(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    base = "/api/tenants/acme"
    assert admin.post(f"{base}/connections", SPLUNK)[0] == 200
    service = {"id": "web", "waf": "akamai", "connection": "siem", "source": {"query": "search index=waf"}}
    cf = {"id": "cf", "type": "cloudflare", "secret": "token-cf-123"}
    assert admin.post(f"{base}/connections", cf)[0] == 200
    tests: list[tuple[str, dict[str, Any], str]] = [
        (f"{base}/connections", {**SPLUNK, "id": "a", "data": {"url": "https://[x"}}, "The address of the connection"),
        (f"{base}/connections", {**SPLUNK, "id": "a", "data": {}}, "Enter the address"),
        (f"{base}/connections", {**SPLUNK, "id": "a", "data": {"url": "http://s.example"}}, "unencrypted"),
        (f"{base}/connections", {**SPLUNK, "id": "a", "data": {"url": "https://s.example", "wait": 0}}, "wait"),
        (f"{base}/connections", {**SPLUNK, "id": "a", "data": {"bad_url": "x"}}, "not recognized"),
        (f"{base}/connections", {**SPLUNK, "id": "a", "type": "ftp"}, "connection type"),
        (f"{base}/services", {**service, "window_minutes": 0}, "The window must be between 1 and 1440 minutes."),
        (f"{base}/services", {**service, "window_minutes": 7}, "equal parts"),
        (f"{base}/services", {**service, "baseline_days": 99}, "days"),
        (f"{base}/services", {**service, "sensitive_paths": ["bad"]}, "sensitive path"),
        (f"{base}/services", {**service, "thresholds": {"min_signals": 9}}, "A detection setting"),
        (f"{base}/services", {**service, "waf": "x"}, "Choose a WAF"),
        (f"{base}/services", {**service, "source": {}}, "query is missing"),
        (f"{base}/services", {**service, "made_up_x": 1}, "not recognized"),
        (f"{base}/services", {"id": "web", "waf": "cloudflare", "connection": "cf", "zone": ""}, "has not been chosen"),
        ("/api/tenants", {"id": "other", "name": "x", "use_llm": "no"}, "AI model"),
        ("/api/tenants", {"id": "other", "name": " "}, "name"),
        ("/api/users", {"name": "b", "password": PASSWORD, "role": "boss"}, "The role"),
    ]
    for path, body, text in tests:
        status_code, r = admin.post(path, body)
        assert status_code == 422 and text in r["error"], (body, r)
        assert not re.search(r"services\.|data\.|notifications\.|[a-z]+_[a-z_]+", r["error"]), r["error"]


def test_the_demo_does_not_bury_its_passwords(caplog: pytest.LogCaptureFixture) -> None:
    from oaw.server import _quiet_demo

    log = logging.getLogger("oaw")
    with caplog.at_level(logging.INFO):  # the level the command sets
        with _quiet_demo(True):
            log.info("36 of 144 windows loaded")
            log.warning("something to read")
        with _quiet_demo(False):
            log.info("not the demo")
    assert caplog.messages == ["something to read", "not the demo"]
