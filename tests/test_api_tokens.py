"""API tokens: a token is its owner with less, and never more. Written from the side of whoever has stolen one,
of a user with few permissions and of a page in another site."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from oaw import api as api_module
from oaw import auth as auth_module
from oaw import totp
from oaw.auth import MAX_TOKEN_DAYS, MAX_TOKENS, TOKEN_SCOPES, Auth
from oaw.cli import main
from oaw.inventory import Inventory
from oaw.model import Rule
from oaw.server import Soc, prepare_demo
from oaw.store import SCHEMA, Store
from tests.test_server import DATA, PASSWORD, Browser, SetupSession, soc  # noqa: F401  (the fixture)

ROOT = Path(__file__).parent.parent
# What a token may reach, written down a second time on purpose: a route that is added to the table, or whose
# column changes, fails here until somebody decides it in this list too. Everything else is closed.
TOKEN_ROUTES = {
    ("GET", "/api/session"): "read",
    ("GET", "/api/queue"): "read",
    ("GET", "/api/proposals/([^/]+)"): "read",
    ("GET", "/api/tenants/([^/]+)/services/([^/]+)/actors"): "read",
    ("GET", "/api/tenants/([^/]+)/services/([^/]+)/deployments"): "read",
    ("GET", "/api/overview"): "read",
    ("GET", "/api/metrics"): "read",
    ("GET", "/api/report"): "read",
    ("GET", "/api/tenants"): "read",
    ("GET", "/api/audit"): "read",
    ("POST", "/api/proposals/([^/]+)/decide"): "decide",
    ("POST", "/api/proposals/([^/]+)/assign"): "decide",
    ("POST", "/api/proposals/([^/]+)/note"): "decide",
    ("POST", "/api/proposals/([^/]+)/known-actor"): "decide",
    ("POST", "/api/tenants/([^/]+)/services/([^/]+)/actors"): "decide",
    ("POST", "/api/tenants/([^/]+)/services/([^/]+)/actors/([^/]+)/remove"): "decide",
    ("POST", "/api/tenants/([^/]+)/services/([^/]+)/deployments"): "decide",
    ("POST", "/api/tenants/([^/]+)/services/([^/]+)/deployments/([^/]+)/end"): "decide",
}
# what no token may ever be given, whatever the list above says one day
NEVER = re.compile(
    r"/api/(login|logout|my-|tokens|users|models)|/(connections|zones)|/services(/[^/]+\)?)?(/history)?$"
)


class Client:
    """What an integration is: a token and nothing else. No cookie and no X-OAW header."""

    def __init__(self, port: int, token: str):
        self.http, self.token = Browser(port), token

    def _hdr(self, more: dict[str, str]) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", **{k.replace("_", "-"): v for k, v in more.items()}}

    def get(self, path: str, **hdr: str) -> tuple[int, Any]:
        status_code, out, text = self.http.raw("GET", path, hdr=self._hdr(hdr))
        return status_code, json.loads(text) if out["Content-Type"].startswith("application/json") else text

    def post(self, path: str, body: Any = None, **hdr: str) -> tuple[int, Any]:
        headers = {"Content-Type": "application/json", **self._hdr(hdr)}
        status_code, _, text = self.http.raw("POST", path, json.dumps(body or {}).encode(), headers)
        return status_code, json.loads(text)


def new_token(
    m: SetupSession, user: str, scope: str = "read", nav: Browser | None = None, **more: Any
) -> tuple[Client, dict[str, Any]]:
    """With ``nav``, from that session: a user with a second factor does not get in with the password alone."""
    body = {"password": m.keys[user], "name": f"{user} {scope}", "scope": scope, **more}
    status_code, r = (nav or m.nav(user)).post("/api/my-tokens", body)
    assert status_code == 200, r
    return Client(m.port, r["token"]), r


def with_alert(m: SetupSession, tenant: str = "acme", signature: str = "x") -> str:
    """A service of the tenant and an alert with a rule on it."""
    db = m.db()
    try:
        inv = Inventory(db)
        if tenant not in {c["id"] for c in inv.tenants()}:
            inv.add_tenant(tenant, tenant.upper())
        if not inv.services(tenant):
            inv.add_connection(tenant, "s", "splunk", {"url": "https://s.example"})
            inv.add_service(tenant, "web", {"connection": "s", "waf": "aws", "source": {"query": "search x"}})
        return db.create_proposal(f"{tenant}/web", 600, "alert_with_rule", signature, Rule.of({"asn": 64500}),
                                  dict(DATA), tenant=tenant)  # fmt: skip
    finally:
        db.close()


def week_ahead() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() + 7 * 86_400))


def rows(m: SetupSession, query: str, *args: Any) -> list[dict[str, Any]]:
    db = m.db()
    try:
        return [dict(f) for f in db.db.execute(query, args)]
    finally:
        db.close()


# --- creating, listing and revoking ------------------------------------------------


def test_a_token_is_shown_once_and_only_its_hash_is_kept(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    assert ana.get("/api/my-tokens")[1] == {"tokens": [], "scopes": list(TOKEN_SCOPES), "days": 90}
    # an open session is not enough: the password again, as for the second factor
    assert ana.post("/api/my-tokens", {"name": "soar"})[0] == 422
    # 422 and not 401, as with the second factor: the session is still good and the page stays where it is
    status_code, r = ana.post("/api/my-tokens", {"password": "not this one at all", "name": "soar"})
    assert status_code == 422 and r["code"] == "current_password_wrong" and ana.get("/api/session")[0] == 200
    status_code, made = ana.post("/api/my-tokens", {"password": PASSWORD, "name": " soar "})
    token = made.pop("token")
    assert status_code == 200 and re.fullmatch(r"oaw_[0-9a-f]{12}_[A-Za-z0-9_-]{43}", token)
    assert token.split("_")[1] == made["id"]
    assert (made["user"], made["name"], made["scope"], made["state"]) == ("ana", "soar", "read", "active")
    assert made["expires"] - made["created"] == 90 * 86_400 and made["last_used"] is None

    listed = ana.get("/api/my-tokens")[1]["tokens"]
    assert listed == [made] and token not in json.dumps(listed)
    stored = rows(soc, "SELECT * FROM api_tokens")
    assert len(stored) == 1 and token not in json.dumps(stored) and token.split("_")[2] not in json.dumps(stored)
    assert len(stored[0]["token_hash"]) == 64
    # what is on disk does not hold it either
    for file in soc.folder.iterdir():
        if file.is_file():
            assert token.encode() not in file.read_bytes(), file.name
    assert Client(soc.port, token).get("/api/session")[1]["token"] == {"id": made["id"], "scope": "read"}


@pytest.mark.parametrize(
    "bad",
    [
        {"name": ""}, {"name": "   "}, {"name": "x" * 101}, {"name": "a\nb"}, {"name": 5}, {"scope": "admin"},
        {"scope": "administer"}, {"scope": ["decide"]}, {"days": 0}, {"days": -1}, {"days": MAX_TOKEN_DAYS + 1},
        {"days": "90"}, {"days": True}, {"days": 1.5}, {"days": None}, {"user": "admin"}, {"expires": 2**40},
    ],
)  # fmt: skip
def test_what_a_token_cannot_be_created_with(soc: SetupSession, bad: dict[str, Any]) -> None:  # noqa: F811
    status_code, r = soc.nav("ana").post("/api/my-tokens", {"password": PASSWORD, "name": "soar", **bad})
    assert status_code == 422 and "token" not in r, r
    assert rows(soc, "SELECT * FROM api_tokens") == []


def test_expiry_is_required_and_bounded_and_so_is_how_many(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    year = ana.post("/api/my-tokens", {"password": PASSWORD, "name": "a year", "days": MAX_TOKEN_DAYS})[1]
    assert year["expires"] - year["created"] == 365 * 86_400
    db = soc.db()
    try:
        for i in range(MAX_TOKENS - 1):
            Auth(db).create_token("ana", f"t{i}")
        # an expired one does not count against the limit; one more in force does
        Auth(db).create_token("admin", "of someone else")
    finally:
        db.close()
    status_code, r = ana.post("/api/my-tokens", {"password": PASSWORD, "name": "one too many"})
    assert status_code == 422 and r["code"] == "token_too_many"
    assert ana.post(f"/api/my-tokens/{year['id']}/revoke")[0] == 200
    assert ana.post("/api/my-tokens", {"password": PASSWORD, "name": "now it fits"})[0] == 200


def test_revoking_ones_own_and_the_administrator_everyones(soc: SetupSession) -> None:  # noqa: F811
    ana, admin = soc.nav("ana"), soc.nav("admin")
    of_ana, made = new_token(soc, "ana")
    of_admin, made_admin = new_token(soc, "admin")
    assert of_ana.get("/api/queue")[0] == 200

    # somebody else's does not exist, for whoever is not an administrator
    assert ana.post(f"/api/my-tokens/{made_admin['id']}/revoke")[0] == 404
    assert admin.post(f"/api/my-tokens/{made['id']}/revoke")[0] == 404
    assert ana.get("/api/tokens")[0] == 403 and ana.post(f"/api/tokens/{made_admin['id']}/revoke")[0] == 403
    assert (
        ana.post("/api/my-tokens/..%2f/revoke")[0] == 404 and ana.post("/api/my-tokens/zzzzzzzzzzzz/revoke")[0] == 404
    )
    assert of_admin.get("/api/queue")[0] == 200

    every = admin.get("/api/tokens")[1]["tokens"]
    assert {(k["user"], k["state"]) for k in every} == {("ana", "active"), ("admin", "active")}
    assert all("token" not in k and "token_hash" not in k for k in every)
    assert every[[k["id"] for k in every].index(made["id"])]["last_ip"] == "127.0.0.1"

    assert admin.post(f"/api/tokens/{made['id']}/revoke") == (200, {"ok": True})
    assert admin.post(f"/api/tokens/{made['id']}/revoke")[0] == 200  # twice changes nothing
    assert of_ana.get("/api/queue")[0] == 401
    assert ana.get("/api/my-tokens")[1]["tokens"][0]["state"] == "revoked"
    assert ana.post(f"/api/my-tokens/{made['id']}/revoke")[0] == 200
    audit = [(x["user"], x["action"], x["object"]) for x in rows(soc, "SELECT * FROM admin_audit")]
    assert audit.count(("admin", "token_revoke", f"token:{made['id']}")) == 1
    assert ("ana", "token_add", f"token:{made['id']}") in audit


# --- authentication ----------------------------------------------------------------


def test_with_a_token_there_is_no_cookie_and_no_csrf_header(soc: SetupSession) -> None:  # noqa: F811
    pid = with_alert(soc)
    client, _ = new_token(soc, "ana", "decide")
    assert client.get("/api/queue")[1]["proposals"][0]["id"] == pid
    assert client.post(f"/api/proposals/{pid}/note", {"text": "from the SOAR"}) == (200, {"ok": True})
    # the rest of what is asked of a request that changes something stays
    hdr = {"Authorization": f"Bearer {client.token}"}
    assert client.http.raw("POST", f"/api/proposals/{pid}/note", b"{}", hdr)[0] == 415
    assert (
        client.http.raw("PUT", f"/api/proposals/{pid}/note", b"{}", hdr | {"Content-Type": "application/json"})[0]
        == 405
    )
    for scheme in ("bearer", "BEARER"):
        assert client.http.raw("GET", "/api/queue", hdr={"Authorization": f"{scheme}  {client.token} "})[0] == 200
    # no answer ever sets a cookie: a token does not become a session
    status_code, out, _ = client.http.raw("GET", "/api/session", hdr=hdr)
    assert status_code == 200 and "Set-Cookie" not in out


def test_a_cookie_and_a_token_together_are_rejected(soc: SetupSession) -> None:  # noqa: F811
    client, _ = new_token(soc, "ana", "decide")
    admin = soc.nav("admin")
    both = {"Authorization": f"Bearer {client.token}"}
    status_code, r = admin.get("/api/session", **both)
    assert status_code == 400 and r["code"] == "two_credentials"
    assert admin.post("/api/users", {"name": "eve", "password": PASSWORD, "role": "admin"}, **both)[0] == 400
    assert admin.post("/api/logout", **both)[0] == 400 and admin.get("/api/session")[0] == 200
    # the same with a cookie that is worth nothing, and with a token that is worth nothing
    stale = Browser(soc.port)
    stale.cookie = "oaw_soc=whatever"
    assert stale.get("/api/session", **both)[0] == 400
    assert admin.get("/api/session", Authorization="Bearer oaw_nothing")[0] == 400
    # another scheme is not ours (a proxy in front may use it): the session goes on as always
    assert admin.get("/api/session", Authorization="Basic YTpi")[0] == 200
    assert Browser(soc.port).get("/api/session", Authorization="Basic YTpi")[0] == 401


def test_a_page_of_another_site_gains_nothing(soc: SetupSession) -> None:  # noqa: F811
    client, _ = new_token(soc, "ana", "decide")
    plain = Browser(soc.port)
    json_ = {"Content-Type": "application/json"}
    body = json.dumps({"user": "ana", "password": PASSWORD}).encode()
    # only a token that has been proved lifts the X-OAW header: one that is not valid, or a public route, do not
    assert plain.raw("POST", "/api/login", body, json_)[0] == 403
    assert plain.raw("POST", "/api/login", body, json_ | {"Authorization": f"Bearer {client.token}"})[0] == 403
    assert plain.raw("POST", "/api/login", body, json_ | {"Authorization": "Bearer oaw_x"})[0] == 403
    assert plain.raw("POST", "/api/proposals/00000000/note", b"{}", json_ | {"Authorization": "Bearer oaw_x"})[0] == 401
    # and a session still needs it, whatever else the request carries
    ana = soc.nav("ana")
    assert ana.raw("POST", "/api/logout", b"{}", json_ | {"Authorization": "Basic YTpi"})[0] == 403


def test_every_token_that_is_not_valid_gets_the_same_answer(soc: SetupSession) -> None:  # noqa: F811
    soc.soc.api.attempts = api_module.LoginAttempts()
    db = soc.db()
    try:
        auth = Auth(db)
        now = int(time.time())
        _, expired = auth.create_token("ana", "old", "read", 1, now - 2 * 86_400)
        revoked_row, revoked = auth.create_token("ana", "gone")
        auth.revoke_token(revoked_row.id)
        _, removed = auth.create_token("admin", "of a removed user")
        auth.add_user("bea", PASSWORD, "admin")
        auth.disable("admin")
    finally:
        db.close()
    _, valid = new_token(soc, "ana")
    wrong_end = valid["token"][:-4] + ("abcd" if not valid["token"].endswith("abcd") else "dcba")
    answers = set()
    for token in (expired, revoked, removed, wrong_end, "oaw_" + "0" * 12 + "_" + "A" * 43, "x" * 5_000, "oaw_", "ñ€"):
        soc.soc.api.attempts = api_module.LoginAttempts()  # the delay of the throttle is another test
        hdr = {"Authorization": "Bearer " + token.encode().decode("latin-1")}
        status_code, _, text = Browser(soc.port).raw("GET", "/api/queue", hdr=hdr)
        answers.add((status_code, text))
        assert Browser(soc.port).raw("GET", "/api/does-not-exist", hdr=hdr)[0] == 401  # nor what exists
    assert len(answers) == 1 and next(iter(answers))[0] == 401
    assert json.loads(next(iter(answers))[1])["code"] == "token_not_valid"
    # activating the user again does not bring their tokens back
    db = soc.db()
    try:
        Auth(db).update_user("admin", active=True)
    finally:
        db.close()
    assert Client(soc.port, removed).get("/api/queue")[0] == 401


def test_bad_tokens_from_an_address_are_slowed_down(soc: SetupSession, caplog: Any) -> None:  # noqa: F811
    client, _ = new_token(soc, "ana")
    assert client.get("/api/queue")[0] == 200
    bad = Client(soc.port, "oaw_" + "f" * 12 + "_" + "B" * 43)
    with caplog.at_level(logging.WARNING, logger="oaw"):
        assert [bad.get("/api/queue")[0] for _ in range(api_module.FREE_ATTEMPTS)] == [401] * api_module.FREE_ATTEMPTS
    assert "API token not valid from 127.0.0.1" in caplog.text
    # from here each failure doubles the wait of the next try, starting at two seconds. With a few more it is minutes:
    # set by hand so that the test does not depend on how fast this machine is
    key = ("127.0.0.1", api_module.TOKEN_ATTEMPTS)
    assert soc.soc.api.attempts._failures[key][0] == api_module.FREE_ATTEMPTS
    soc.soc.api.attempts._failures[key] = (12, time.monotonic())
    status_code, r = bad.get("/api/queue")
    assert status_code == 429 and r["code"] == "too_many_attempts"
    # guessing is not cheaper against a route that changes something
    assert bad.post("/api/proposals/00000000/note", {"text": "x"})[0] == 429
    # it is per address, like passwords: a good token from there waits too, and nothing is said about it
    assert client.get("/api/queue") == bad.get("/api/queue")
    # but the console is not shut out, nor is the login of a person
    assert soc.nav("ana").get("/api/queue")[0] == 200
    soc.soc.api.attempts._failures[key] = (12, time.monotonic() - api_module.ATTEMPT_WINDOW - 1)
    assert client.get("/api/queue")[0] == 200  # and it is forgotten after a while
    failed = rows(soc, "SELECT * FROM admin_audit WHERE action='token_failed'")
    assert len(failed) == api_module.FREE_ATTEMPTS and "ip=127.0.0.1" in failed[0]["detail"]


def test_requests_per_token_have_a_ceiling(soc: SetupSession) -> None:  # noqa: F811
    soc.soc.api.token_rate = api_module.Rate(3)
    one, _ = new_token(soc, "ana")
    other, _ = new_token(soc, "ana")
    # eight and not four: the minute may turn over in the middle, and that is one fresh start at most
    answers = [one.get("/api/session") for _ in range(8)]
    assert [a[0] for a in answers[:3]] == [200, 200, 200]
    assert next(a[1]["code"] for a in answers if a[0] == 429) == "token_rate"
    assert other.get("/api/session")[0] == 200 and soc.nav("ana").get("/api/session")[0] == 200
    rate = api_module.Rate(2)
    assert [rate.take("a") for _ in range(3)] == [True, True, False] and rate.take("b")
    rate._window -= 1  # the next minute
    assert rate.take("a")


# --- never more than the owner, and less than the owner ----------------------------


def test_the_owner_is_looked_up_on_every_request(soc: SetupSession) -> None:  # noqa: F811
    pid = with_alert(soc)
    client, made = new_token(soc, "ana", "decide")
    admin = soc.nav("admin")
    assert client.get(f"/api/proposals/{pid}")[1]["can_decide"] is True

    # read-only from now on: the token that could decide no longer can
    assert admin.post("/api/users/ana", {"role": "read-only"})[0] == 200
    assert client.get(f"/api/proposals/{pid}")[1]["can_decide"] is False
    status_code, r = client.post(f"/api/proposals/{pid}/note", {"text": "x"})
    assert status_code == 403 and r["code"] == "read_only_tenant"

    # the tenant is taken away: its alerts stop existing for the token at once
    assert admin.post("/api/users/ana", {"role": "analyst", "tenants": []})[0] == 200
    assert client.get(f"/api/proposals/{pid}")[0] == 404 and client.get("/api/queue")[1]["proposals"] == []
    assert client.post(f"/api/proposals/{pid}/decide", {"action": "reject", "reason": "x"})[0] == 404
    assert client.get("/api/tenants/acme/services/web/actors")[0] == 404
    assert admin.post("/api/users/ana", {"tenants": ["acme"]})[0] == 200
    assert client.get(f"/api/proposals/{pid}")[0] == 200

    # an administrator's token does not become one because its owner is promoted, either
    assert admin.post("/api/users/ana", {"role": "admin", "current_password": PASSWORD})[0] == 200
    assert client.get("/api/users")[0] == 403 and client.get("/api/session")[1]["permissions"]["administer"] is False

    # removed: nothing; and the token is revoked for good
    assert admin.post("/api/users/ana", {"active": False})[0] == 200
    assert client.get("/api/queue")[0] == 401
    assert admin.get("/api/tokens")[1]["tokens"][0]["state"] == "revoked"
    assert rows(soc, "SELECT user FROM admin_audit WHERE action='token_revoke' AND object=?", f"token:{made['id']}")


def test_a_token_does_not_see_the_tenants_of_others(soc: SetupSession) -> None:  # noqa: F811
    mine, theirs = with_alert(soc), with_alert(soc, "globex")
    client, _ = new_token(soc, "ana", "decide")
    assert [p["id"] for p in client.get("/api/queue")[1]["proposals"]] == [mine]
    assert client.get("/api/queue?tenant=globex")[0] == 404 and client.get("/api/metrics?tenant=globex")[0] == 404
    assert client.get(f"/api/proposals/{theirs}")[0] == 404
    for path, body in (
        (f"/api/proposals/{theirs}/decide", {"action": "reject", "reason": "x"}),
        (f"/api/proposals/{theirs}/note", {"text": "x"}),
        (f"/api/proposals/{theirs}/assign", {"user": "ana"}),
        (f"/api/proposals/{theirs}/known-actor", {"asn": 64500, "note": "x", "expires": week_ahead()}),
        ("/api/tenants/globex/services/web/actors", {"asn": 64500, "note": "x", "expires": week_ahead()}),
        ("/api/tenants/globex/services/web/deployments", {"hours": 1, "reason": "x"}),
    ):
        assert client.post(path, body)[0] == 404, path
    assert client.get("/api/tenants/globex/services/web/deployments")[0] == 404
    assert [c["id"] for c in client.get("/api/tenants")[1]["tenants"]] == ["acme"]
    assert [c["id"] for c in client.get("/api/overview")[1]["tenants"]] == ["acme"]
    assert {x["tenant"] for x in client.get("/api/audit")[1]["decisions"]} <= {"acme"}
    assert rows(soc, "SELECT status FROM proposals WHERE id=?", theirs) == [{"status": "pending"}]


def test_a_token_that_reads_cannot_write(soc: SetupSession) -> None:  # noqa: F811
    pid = with_alert(soc)
    reader, made = new_token(soc, "admin", "read")
    assert reader.get(f"/api/proposals/{pid}")[1]["can_decide"] is False
    assert reader.get("/api/session")[1]["permissions"] == {"decide": False, "administer": False}
    for path, body in (
        (f"/api/proposals/{pid}/decide", {"action": "reject", "reason": "x"}),
        (f"/api/proposals/{pid}/assign", {"user": "ana"}),
        (f"/api/proposals/{pid}/note", {"text": "x"}),
        (f"/api/proposals/{pid}/known-actor", {"asn": 64500, "note": "x", "expires": week_ahead()}),
        ("/api/tenants/acme/services/web/actors", {"asn": 64500, "note": "x", "expires": week_ahead()}),
        ("/api/tenants/acme/services/web/actors/abcd/remove", {}),
        ("/api/tenants/acme/services/web/deployments", {"hours": 1, "reason": "x"}),
        ("/api/tenants/acme/services/web/deployments/1/end", {}),
    ):
        status_code, r = reader.post(path, body)
        assert status_code == 403 and r["code"] == "token_read_only", path
    after = rows(soc, "SELECT status, assignee FROM proposals WHERE id=?", pid)
    assert after == [{"status": "pending", "assignee": None}]
    assert rows(soc, "SELECT * FROM notes") == [] and rows(soc, "SELECT * FROM actors") == []
    # what was refused is on record, with the token that tried
    refused = rows(soc, "SELECT * FROM admin_audit WHERE action='refused'")
    assert refused and all(json.loads(x["data"])["token"] == made["id"] for x in refused)


def test_a_token_that_decides_does_not_administer(soc: SetupSession) -> None:  # noqa: F811
    """Even if its owner is an administrator: the token is for alerts."""
    with_alert(soc)
    client, made = new_token(soc, "admin", "decide")
    assert client.get("/api/session")[1]["permissions"] == {"decide": True, "administer": False}
    before = rows(soc, "SELECT name, role, tenants, active, password_hash, totp_secret, totp_pending FROM users")
    for path, body in (
        ("/api/users", {"name": "eve", "password": PASSWORD, "role": "admin"}),
        ("/api/users/ana", {"role": "admin", "password": PASSWORD}),
        ("/api/users/ana", {"active": False}),
        ("/api/tenants", {"id": "evil", "name": "Evil"}),
        ("/api/tenants/acme", {"name": "Other"}),
        ("/api/tenants/acme/connections", {"id": "c", "type": "splunk", "data": {"url": "https://x.example"}, "secret": "s3cret-value"}),
        ("/api/tenants/acme/services", {"id": "w2", "connection": "s", "waf": "aws"}),
        ("/api/tenants/acme/services/web", {"active": False}),
        ("/api/models/connections", {"id": "m", "provider": "ollama", "url": "http://127.0.0.1:1"}),
        ("/api/models/agents", {}),
        ("/api/my-password", {"current": PASSWORD, "new": "another really long password"}),
        ("/api/my-totp/begin", {"password": PASSWORD}),
        ("/api/my-totp/confirm", {"code": "123456"}),
        ("/api/my-totp/disable", {"password": PASSWORD}),
        ("/api/my-tokens", {"password": PASSWORD, "name": "child", "scope": "decide"}),
        (f"/api/my-tokens/{made['id']}/revoke", {}),
        (f"/api/tokens/{made['id']}/revoke", {}),
        ("/api/logout", {}),
    ):  # fmt: skip
        status_code, r = client.post(path, body)
        assert status_code == 403 and r["code"] == "token_not_allowed", path
    for path in ("/api/users", "/api/models", "/api/models/agents", "/api/tenants/acme/connections", "/api/tokens",
                 "/api/my-tokens"):  # fmt: skip
        status_code, r = client.get(path)
        assert status_code == 403 and r["code"] == "token_not_allowed", path
    assert (
        rows(soc, "SELECT name, role, tenants, active, password_hash, totp_secret, totp_pending FROM users") == before
    )
    assert [k["id"] for k in rows(soc, "SELECT id FROM api_tokens")] == [made["id"]]
    assert [c["id"] for c in soc.nav("admin").get("/api/tenants")[1]["tenants"]] == ["acme"]
    # and what an administrator sees more of in the routes it does reach, the token does not see
    audit = client.get("/api/audit")[1]
    assert audit["administration"] == [] and soc.nav("admin").get("/api/audit")[1]["administration"]
    assert client.get("/api/queue")[0] == 200  # it still works for what it is for


def _address(pattern: str) -> str:
    """A concrete address for a route of the table, with names that exist in ``with_alert``."""
    values = iter(("acme", "web", "1"))
    if pattern.startswith("/api/proposals/"):
        values = iter(("0" * 8,))
    elif pattern.startswith(("/api/users/", "/api/models/", "/api/tokens/", "/api/my-tokens/")):
        values = iter(("a" * 12,))
    out = re.sub(r"\(\[\^/\]\+\)", lambda _: next(values), pattern)
    assert "(" not in out and "[" not in out, pattern
    return out


def test_the_whole_route_table_from_a_token(soc: SetupSession) -> None:  # noqa: F811
    """Walks every route there is. One that is added later is closed to tokens until this list says otherwise."""
    with_alert(soc)
    routes = soc.soc.api.paths
    declared = {(r.method, r.pattern.pattern): r.token for r in routes}
    assert len(declared) == len(routes) > 50
    assert {k: v for k, v in declared.items() if v} == TOKEN_ROUTES
    for r in routes:
        assert r.token in ("", *TOKEN_SCOPES), r.pattern.pattern
        if r.token:
            # reading is GET and deciding is POST; never a public or an administration route
            assert r.permission == "session" and r.method == {"read": "GET", "decide": "POST"}[r.token]
            assert not NEVER.search(r.pattern.pattern), r.pattern.pattern
        if r.permission == "admin" or NEVER.search(r.pattern.pattern):
            assert r.token == "", r.pattern.pattern

    # and now for real, with the two tokens of an administrator, who is who could do the most
    soc.soc.api.token_rate = api_module.Rate(10_000)
    decide, _ = new_token(soc, "admin", "decide")
    read, _ = new_token(soc, "admin", "read")
    reached = {}
    for r in routes:
        key, address = (r.method, r.pattern.pattern), _address(r.pattern.pattern)
        for client in (decide, read):
            status_code, answer = client.get(address) if r.method == "GET" else client.post(address, {})
            code = answer.get("code") if isinstance(answer, dict) else None
            if r.permission == "public":
                continue  # they ask for no credentials at all: the token adds nothing
            refused = status_code == 403 and code in ("token_not_allowed", "token_read_only")
            wanted = "token_read_only" if r.token == "decide" and client is read else "token_not_allowed"
            if r.token == "" or (r.token == "decide" and client is read):
                assert status_code == 403 and code == wanted, (key, status_code, answer)
            else:
                assert not refused and status_code != 401, (key, status_code, answer)
                reached[key] = r.token
    assert reached == TOKEN_ROUTES
    assert soc.nav("admin").get("/api/session")[0] == 200  # the sweep has not broken anything for people


def test_a_token_cannot_make_or_keep_another_token(soc: SetupSession) -> None:  # noqa: F811
    client, made = new_token(soc, "ana", "decide")
    assert client.post("/api/my-tokens", {"password": PASSWORD, "name": "child"})[0] == 403
    assert client.get("/api/my-tokens")[0] == 403
    # changing the password revokes the tokens with the other sessions: one made by whoever knew the old
    # password would outlive the change
    ana = soc.nav("ana")
    assert ana.post("/api/my-password", {"current": PASSWORD, "new": "another really long password"})[0] == 200
    assert client.get("/api/queue")[0] == 401
    assert ana.get("/api/my-tokens")[1]["tokens"][0]["state"] == "revoked"
    # and so does an administrator setting a new one from the command line
    db = soc.db()
    try:
        _, token = Auth(db).create_token("ana", "again")
        assert Auth(db).token_user(token) is not None
        Auth(db, "console").change_password("ana", "yet another long password")
        assert Auth(db).token_user(token) is None
        assert made["id"] in {k.id for k in Auth(db).tokens("ana") if k.revoked}
    finally:
        db.close()


def test_the_user_object_of_a_token_decides_less(tmp_path: Path) -> None:
    db = Store(tmp_path / "a.db")
    inv, auth = Inventory(db), Auth(db)
    inv.add_tenant("acme", "ACME")
    auth.add_user("root", PASSWORD, "admin")
    auth.add_user("ana", PASSWORD, "analyst", ["acme"])
    for name in ("root", "ana"):
        _, read = auth.create_token(name, "r")
        _, decide = auth.create_token(name, "d", "decide")
        r, d = auth.token_user(read, "10.0.0.1"), auth.token_user(decide)
        assert r and d and (r.name, r.role, r.scope, d.scope) == (name, auth.user(name).role, "read", "decide")
        assert r.can("view", "acme") and not r.can("decide", "acme") and not r.can("administer")
        assert d.can("view", "acme") and d.can("decide", "acme") and not d.can("administer")
        assert r.visible_tenants() == auth.user(name).visible_tenants()
    assert not d.can("view", "globex") and auth.user("root").can("administer")
    used = auth.tokens("root")
    assert {(k.name, k.last_ip) for k in used} == {("r", "10.0.0.1"), ("d", "")} and all(k.last_used for k in used)
    assert auth.token_user("") is None and auth.token_user(read + "x") is None
    with pytest.raises(Exception, match="does not exist"):
        auth.create_token("nobody", "x")
    db.close()


# --- business rules do not bend ----------------------------------------------------


def test_a_token_of_the_approver_is_not_the_second_person(tmp_path: Path) -> None:
    """Dual approval is about people: the token of whoever approved is that same person."""
    path, account, keys = prepare_demo(tmp_path)
    server = Soc(path, ("127.0.0.1", 0), account=account)
    server._thread.start()
    m = SetupSession(server, keys, tmp_path)
    try:
        db = m.db()
        Auth(db).add_user("bea", PASSWORD, "analyst", ["acme"])
        m.keys["bea"] = PASSWORD
        # this service asks for it: whoever approves the rule cannot be the one who creates it
        Inventory(db).update_service("acme", "shop", {"dual_approval": True})
        pid = db.create_proposal("acme/shop", int(time.time()) - 600, "alert_with_rule", "x",
                                 Rule.of({"asn": 64500}), dict(DATA), tenant="acme")  # fmt: skip
        db.close()
        admin, of_admin = m.nav("admin"), new_token(m, "admin", "decide")[0]
        of_bea, made = new_token(m, "bea", "decide")
        apply = {"action": "apply", "reason": "a scanner"}
        # alone and in one step, no: neither the person nor their token
        assert of_admin.post(f"/api/proposals/{pid}/decide", apply)[1]["code"] == "apply_needs_second_person"
        assert admin.post(f"/api/proposals/{pid}/decide", {"action": "approve", "reason": "a scanner"})[0] == 200
        for who in (of_admin, admin):
            status_code, r = who.post(f"/api/proposals/{pid}/decide", apply)
            assert status_code == 422 and r["code"] == "apply_by_another_person"
            assert who.get(f"/api/proposals/{pid}")[1]["can_apply"] is False
        assert account.rules.get("a" * 32, []) == []
        # a token of another person is another person
        status_code, r = of_bea.post(f"/api/proposals/{pid}/decide", apply)
        assert (status_code, r["status"], r["applied"]) == (200, "approved", True), r
        assert [x["ref"] for x in account.rules.get("a" * 32, [])] == [f"oaw_{pid}"]
        history = rows(m, "SELECT person, action, detail FROM audit WHERE proposal=? ORDER BY id", pid)
        by_token = [(x["person"], x["action"]) for x in history if json.loads(x["detail"] or "{}").get("token")]
        assert ("bea", "applied") in by_token and all(person == "bea" for person, _ in by_token)
        assert all(json.loads(x["detail"])["token"] == made["id"] for x in history if x["person"] == "bea")
    finally:
        server.halt()


def test_a_soar_closes_an_alert_as_known_actor_with_a_token_and_nothing_else(soc: SetupSession) -> None:  # noqa: F811
    """The walkthrough of the plan: the webhook arrives, the SOAR reads the alert and closes it."""
    pid = with_alert(soc)
    soar, made = new_token(soc, "ana", "decide", name="soar", days=30)
    queue = soar.get("/api/queue?status=pending")[1]
    assert queue["total"] == 1 and queue["proposals"][0]["id"] == pid
    alert = soar.get(f"/api/proposals/{pid}")[1]
    assert alert["status"] == "pending" and alert["can_decide"] and alert["neutral_rule"]
    assert soar.post(f"/api/proposals/{pid}/assign", {"user": "ana"})[0] == 200
    assert soar.post(f"/api/proposals/{pid}/note", {"text": "INC-42: the scanner of the audit"})[0] == 200
    known = {"asn": 64500, "note": "Audit scanner (INC-42)", "expires": week_ahead()}
    status_code, r = soar.post(f"/api/proposals/{pid}/known-actor", known)
    assert status_code == 200 and r["status"] == "legitimate", r
    assert soar.get("/api/tenants/acme/services/web/actors")[1]["actors"][0]["note"] == "Audit scanner (INC-42)"
    assert soar.post("/api/tenants/acme/services/web/deployments", {"hours": 2, "reason": "release 4.2"})[0] == 200
    opened = soar.get("/api/tenants/acme/services/web/deployments")[1]["deployments"]
    assert soar.post(f"/api/tenants/acme/services/web/deployments/{opened[0]['id']}/end")[0] == 200

    # every one of those writes says which token did it, in the audit log people already read
    ana = soc.nav("ana")
    history = ana.get(f"/api/proposals/{pid}")[1]["history"]
    assert [(x["user"], x["action"]) for x in history] == [("ana", "assigned"), ("ana", "noted"), ("ana", "legitimate")]
    stored = rows(soc, "SELECT * FROM audit WHERE proposal=?", pid)
    assert [json.loads(x["detail"])["token"] for x in stored] == [made["id"]] * 3
    admin_rows = rows(soc, "SELECT * FROM admin_audit WHERE object LIKE 'actor:%' OR object LIKE 'deployment:%'")
    assert len(admin_rows) == 3
    for x in admin_rows:
        assert json.loads(x["data"])["token"] == made["id"] and x["detail"].endswith(f"token={made['id']}")
        assert x["user"] == "ana"
    # what the person does from the console afterwards does not carry it: the mark does not outlive the request
    for _ in range(5):
        assert ana.post("/api/tenants/acme/services/web/deployments", {"hours": 1, "reason": "by hand"})[0] == 200
        ident = ana.get("/api/tenants/acme/services/web/deployments")[1]["deployments"][0]["id"]
        assert ana.post(f"/api/tenants/acme/services/web/deployments/{ident}/end")[0] == 200
    by_hand = rows(soc, "SELECT * FROM admin_audit WHERE object LIKE 'deployment:%' ORDER BY id")[2:]
    assert len(by_hand) == 10 and all("token" not in x["detail"] and "token" not in x["data"] for x in by_hand)
    db = soc.db()
    try:
        assert db.verify_audit() == []
    finally:
        db.close()


def test_the_token_is_in_no_log_and_in_no_audit_entry(soc: SetupSession, caplog: Any) -> None:  # noqa: F811
    pid = with_alert(soc)
    secrets_seen = []
    with caplog.at_level(logging.DEBUG):
        client, made = new_token(soc, "ana", "decide")
        reader, made_reader = new_token(soc, "ana", "read")
        secrets_seen += [client.token, reader.token]
        assert client.post(f"/api/proposals/{pid}/note", {"text": "x"})[0] == 200
        assert client.post(f"/api/proposals/{pid}/decide", {"action": "reject", "reason": "x"})[0] == 200
        assert reader.post(f"/api/proposals/{pid}/note", {"text": "x"})[0] == 403
        assert client.post("/api/users", {})[0] == 403 and client.get("/api/nothing")[0] == 404
        assert client.post(f"/api/proposals/{pid}/note", {"text": 5})[0] == 422
        # one that is almost right, which is the one that tempts to log "to help"
        almost = client.token[:-1] + ("A" if client.token[-1] != "A" else "B")
        secrets_seen.append(almost)
        assert Client(soc.port, almost).get("/api/queue")[0] == 401
        assert soc.nav("ana").post(f"/api/my-tokens/{made['id']}/revoke")[0] == 200
        assert client.get("/api/queue")[0] == 401
        assert soc.nav("admin").get("/api/tokens")[0] == 200
        assert main(["-c", str(soc.folder / "oaw.toml"), "users", "tokens", "ana"]) == 0
    assert "API token not valid" in caplog.text
    everything = (
        caplog.text
        + json.dumps(rows(soc, "SELECT * FROM admin_audit"))
        + json.dumps(rows(soc, "SELECT * FROM audit"))
        + json.dumps(soc.nav("admin").get("/api/audit")[1])
    )
    for secret in secrets_seen:
        assert secret not in everything
        assert secret.split("_", 2)[2] not in everything  # nor the part that is the secret
        assert secret.split("_", 2)[2][:16] not in everything
    assert made["id"] in everything and made_reader["id"] in everything  # the id is what names it


# --- tokens and the second factor ----------------------------------------------------


def _factor_on(n: Browser) -> tuple[str, list[str]]:
    secret = n.post("/api/my-totp/begin", {"password": PASSWORD})[1]["secret"]
    code = totp.code(secret, totp.counter_at(auth_module.time.time()))  # the clock of the program: see ``clock``
    return secret, n.post("/api/my-totp/confirm", {"code": code})[1]["recovery_codes"]


def test_a_token_reaches_no_route_of_the_second_factor(soc: SetupSession, clock: Any) -> None:  # noqa: F811
    ana = soc.nav("ana")
    _, recovery = _factor_on(ana)
    client, _ = new_token(soc, "ana", "decide", nav=ana)
    factor = [r for r in soc.soc.api.paths if "totp" in r.pattern.pattern]
    assert len(factor) >= 3 and all(r.token == "" for r in factor)
    before = rows(
        soc, "SELECT totp_secret, totp_pending, totp_last, failures, locked_until FROM users WHERE name='ana'"
    )
    for r in factor:
        for body in ({}, {"password": PASSWORD}, {"password": PASSWORD, "code": recovery[0]}, {"code": "000000"}):
            address = _address(r.pattern.pattern)
            status_code, answer = client.post(address, body) if r.method == "POST" else client.get(address)
            assert status_code == 403 and answer["code"] == "token_not_allowed", (address, body)
    after = rows(soc, "SELECT totp_secret, totp_pending, totp_last, failures, locked_until FROM users WHERE name='ana'")
    assert after == before and ana.get("/api/session")[1]["totp"] is True
    assert rows(soc, "SELECT count(*) AS n FROM recovery_codes") == [{"n": 10}]  # none was spent


def test_a_token_neither_meets_nor_clears_the_count_of_wrong_codes(soc: SetupSession, clock: Any) -> None:  # noqa: F811
    """The token was made with the password, by whoever was signed in: it is not asked for a code. And using it
    is not a right code, so it does not give back the tries that wrong codes have used up."""
    ana = soc.nav("ana")
    _factor_on(ana)
    client, _ = new_token(soc, "ana", "decide", nav=ana)
    pid = with_alert(soc)
    body = {"user": "ana", "password": PASSWORD}
    for _ in range(auth_module.CODE_FREE + 1):
        soc.soc.api.attempts = api_module.LoginAttempts()  # the count per account is the one under test
        assert soc.nav().post("/api/login", body | {"code": "000000"})[0] in (401, 429)
    q = "SELECT failures, locked_until, last_failure FROM users WHERE name='ana'"
    counted = rows(soc, q)
    assert counted[0]["failures"] >= auth_module.CODE_FREE and counted[0]["locked_until"] > clock.time()
    soc.soc.api.attempts = api_module.LoginAttempts()
    # the account is waiting for its second factor and the token goes on, reading and writing
    assert client.get("/api/queue")[0] == 200 and client.get("/api/session")[1]["totp"] is True
    assert client.post(f"/api/proposals/{pid}/note", {"text": "x"})[0] == 200
    assert client.post(f"/api/proposals/{pid}/decide", {"action": "reject", "reason": "x"})[0] == 200
    assert Client(soc.port, "oaw_nothing").get("/api/queue")[0] == 401  # nor does a bad token add to it
    assert rows(soc, q) == counted
    db = soc.db()
    try:
        assert "ana" in Auth(db).code_delays()
    finally:
        db.close()


def test_password_and_factor_changes_with_tokens_and_sessions(soc: SetupSession, clock: Any) -> None:  # noqa: F811
    ana, other = soc.nav("ana"), soc.nav("ana")
    client, _ = new_token(soc, "ana", "decide")
    # turning the factor on closes the other sessions and revokes the tokens: they get in without the code
    _, recovery = _factor_on(ana)
    assert ana.get("/api/session")[0] == 200 and other.get("/api/session")[0] == 401
    assert client.get("/api/queue")[0] == 401
    client, _ = new_token(soc, "ana", "decide", nav=ana)
    assert client.get("/api/queue")[0] == 200
    other.post("/api/login", {"user": "ana", "password": PASSWORD, "code": recovery[0]})
    assert other.get("/api/session")[0] == 200
    # changing the password closes the other sessions and revokes the tokens, and the factor stays on
    fresh = "another really long password"
    assert ana.post("/api/my-password", {"current": PASSWORD, "new": fresh})[0] == 200
    assert ana.get("/api/session")[1]["totp"] is True and other.get("/api/session")[0] == 401
    assert client.get("/api/queue")[0] == 401
    assert {k["state"] for k in ana.get("/api/my-tokens")[1]["tokens"]} == {"revoked"}
    assert soc.nav().post("/api/login", {"user": "ana", "password": fresh})[1]["code"] == "totp_required"
    # a token made now asks for the new password, and turning the factor off closes sessions but not the token
    soc.keys = soc.keys | {"ana": fresh}
    again, _ = new_token(soc, "ana", nav=ana)
    other.post("/api/login", {"user": "ana", "password": fresh, "code": recovery[1]})
    assert ana.post("/api/my-totp/disable", {"password": fresh, "code": recovery[2]})[0] == 200
    assert other.get("/api/session")[0] == 401 and again.get("/api/queue")[0] == 200


def test_bad_tokens_from_one_ipv6_64_are_one_source(soc: SetupSession) -> None:  # noqa: F811
    api = soc.soc.api
    db = soc.db()
    try:
        _, good = Auth(db).create_token("ana", "soar")

        def ask(ip: str, token: str = "oaw_nothing") -> int:
            try:
                api.user_of(api_module.ApiRequest(db, ip, bearer=token))
            except api_module.Rejection as e:
                return e.status_code
            return 200

        for i in range(api_module.FREE_ATTEMPTS):
            assert ask(f"2001:db8:1:2::{i + 1}") == 401  # a new address for every try
        key = ("2001:db8:1:2::/64", api_module.TOKEN_ATTEMPTS)
        assert api.attempts._failures[key][0] == api_module.FREE_ATTEMPTS
        assert [k for k in api.attempts._failures if k[1] == api_module.TOKEN_ATTEMPTS] == [key]
        api.attempts._failures[key] = (12, time.monotonic())
        assert ask("2001:db8:1:2:ffff::9") == 429 and ask("2001:db8:1:2::77", good) == 429
        assert ask("2001:db8:1:3::1", good) == 200 and ask("2001:db8:1:3::1") == 401
        assert ask("::ffff:192.0.2.7") == 401 and ("192.0.2.7", api_module.TOKEN_ATTEMPTS) in api.attempts._failures
    finally:
        db.via_token = ""
        db.close()


@pytest.mark.parametrize("version", [9, 10])
def test_tokens_in_a_database_of_schema_9_or_10(tmp_path: Path, version: int) -> None:
    path = tmp_path / "v.db"
    if version == 9:
        old = sqlite3.connect(path)
        old.executescript((ROOT / "tests" / "data" / "base_schema_9.sql").read_text())
    else:  # what schema 10 was: today's without the table of tokens
        Store(path).close()
        old = sqlite3.connect(path)
        old.executescript("DROP INDEX api_tokens_user; DROP TABLE api_tokens; PRAGMA user_version=10;")
    assert old.execute("PRAGMA user_version").fetchone()[0] == version
    assert not old.execute("SELECT 1 FROM sqlite_master WHERE name='api_tokens'").fetchone()
    old.close()
    db, new = Store(path), Store(tmp_path / "n.db")
    try:
        assert db.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA == 11
        q = "PRAGMA table_info(api_tokens)"
        assert [tuple(c) for c in db.db.execute(q)] == [tuple(c) for c in new.db.execute(q)]
        assert db.db.execute("SELECT 1 FROM sqlite_master WHERE name='api_tokens_user'").fetchone()
        auth = Auth(db)
        if version == 10:
            auth.add_user("ana", PASSWORD, "read-only")
        _, token = auth.create_token("ana", "soar")
        who = auth.token_user(token)
        assert who and who.name == "ana" and db.verify_audit() == []
    finally:
        db.close()
        new.close()


# --- command line ------------------------------------------------------------------


def test_listing_and_revoking_from_the_command_line(soc: SetupSession, capsys: Any) -> None:  # noqa: F811
    client, made = new_token(soc, "ana", "decide", name="soar")
    assert client.get("/api/queue")[0] == 200
    config = ["-c", str(soc.folder / "oaw.toml")]
    assert main([*config, "users", "tokens", "admin"]) == 0
    assert "has no API tokens" in capsys.readouterr().out
    assert main([*config, "users", "tokens", "ana"]) == 0
    out = capsys.readouterr().out
    assert made["id"] in out and "soar" in out and "decide" in out and "active" in out and "127.0.0.1" in out
    assert client.token not in out and client.token.split("_", 2)[2] not in out
    assert main([*config, "users", "tokens", "nobody"]) != 0
    assert main([*config, "users", "token-revoke", "0" * 12]) != 0
    capsys.readouterr()
    assert main([*config, "users", "token-revoke", made["id"]]) == 0
    assert "revoked" in capsys.readouterr().out
    assert client.get("/api/queue")[0] == 401
    revoked = rows(soc, "SELECT user FROM admin_audit WHERE action='token_revoke'")
    assert revoked == [{"user": "console"}]


# --- the reference cannot drift ----------------------------------------------------


def test_the_reference_names_every_route_a_token_reaches(soc: SetupSession) -> None:  # noqa: F811
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        from api_reference import BEGIN, END, reference
    finally:
        sys.path.pop(0)
    text = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    generated = reference(soc.soc.api)
    assert f"{BEGIN}\n{generated}\n{END}" in text, "run tools/api_reference.py to refresh docs/api.md"
    for (method, pattern), scope in TOKEN_ROUTES.items():
        shown = re.sub(r"\(\[\^/\]\+\)", "{}", pattern)
        line = next(
            x
            for x in generated.splitlines()
            if x.startswith(f"| `{method} ") and re.sub(r"\{\w+\}", "{}", x).startswith(f"| `{method} {shown}`")
        )
        assert f"| {scope} |" in line
    assert "/api/users" not in generated and "my-" not in generated
    # every route of the table has an example to copy
    for method, pattern in TOKEN_ROUTES:
        example = "curl" if method == "GET" else "curl -X POST"
        start = re.sub(r"\(\[\^/\]\+\)", "[^/ ]+", pattern)
        assert re.search(rf"{example}[^\n]*\n?[^\n]*\"\$OAW{start}[\"?]", text), (method, pattern)
