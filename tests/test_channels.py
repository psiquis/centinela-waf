"""Channels from the console: which events, the authentication header of a webhook, and the test event."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import shutil
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from oaw.errors import ConfigError, OAWError, public_message
from oaw.http import Network
from oaw.inventory import Inventory
from oaw.model import Rule
from oaw.notifications import DEFAULT_EVENTS, Remote, auth_header_name, check_channel, send_test
from tests.conftest import Server
from tests.smtp_sink import CERT, Sink
from tests.test_server import SetupSession, set_up

SECRET = "s3cr3t-Header-Value-Only-For-Tests"
HOOK = {"type": "webhook", "url_env": "U", "allow_http": True}


@pytest.fixture
def soc(tmp_path: Path) -> Iterator[SetupSession]:
    m = set_up(tmp_path)
    yield m
    m.soc.halt()


# --- the header -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["Authorization", "authorization", "Api-Key", "X-Api-Key", "X-Auth-Token", "X-XSOAR-Key"]
)
def test_headers_made_for_a_credential_are_accepted(name: str) -> None:
    assert auth_header_name(name).lower() == name.lower()
    assert check_channel({**HOOK, "auth_header": name, "auth_env": "A"})["auth_header"].lower() == name.lower()


@pytest.mark.parametrize("name", [
    "Host", "Content-Length", "Content-Type", "Transfer-Encoding", "Connection", "Cookie", "User-Agent", "Expect",
    "Proxy-Authorization", "Upgrade", "TE", "Trailer", "Via", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
    "X-Real-IP", "X-HTTP-Method-Override", "X-Original-URL", "X-Rewrite-URL", "X-OAW-Signature", "X-Oaw-Date",
    "x-oaw-delivery", "X-Amz-Security-Token", "X-", "X-A B", "X-A:B", "X-A\r\nHost: evil", "Authorization\r\n", "",
    "X-" + "a" * 70, "Autorización", "X-Ñ", None, 5, ["Authorization"],
])  # fmt: skip
def test_headers_that_route_or_frame_the_request_are_refused(name: Any) -> None:
    with pytest.raises(ConfigError) as e:
        auth_header_name(name)
    assert SECRET not in str(e.value)
    with pytest.raises(ConfigError):
        check_channel({**HOOK, "auth_header": name, "auth_env": "A"})


def test_what_a_channel_may_say_about_its_authentication() -> None:
    assert "auth_header" not in check_channel({**HOOK, "auth_user": "oaw", "auth_env": "A"})  # Basic: Authorization
    for bad in (
        {"auth_header": "X-Key"}, {"auth_user": "oaw"},  # no secret
        {"auth_user": "a:b", "auth_env": "A"}, {"auth_user": "", "auth_env": "A"}, {"auth_user": "a\nb", "auth_env": "A"},
        {"auth_user": "ñ", "auth_env": "A"}, {"auth_user": "oaw", "auth_header": "X-Key", "auth_env": "A"},
        {"auth_env": "A"},  # a secret and nowhere to put it
    ):  # fmt: skip
        with pytest.raises(ConfigError):
            check_channel({**HOOK, **bad})
    for kind in ("teams", "slack", "console", "email"):  # only a webhook has one
        with pytest.raises(ConfigError):
            check_channel({"type": kind, "url_env": "U", "auth_header": "X-Key", "auth_env": "A"})


def test_the_header_goes_with_every_request_and_the_signature_stays(server: Server) -> None:
    cfg = {**HOOK, "signature_env": "K", "auth_header": "X-Auth-Token", "auth_env": "A"}
    channel = Remote(cfg, {"U": server.url + "/x", "K": "key", "A": SECRET})
    channel.notice("t", ["l"], "d" * 32)
    got = server.requests[0]
    assert got["headers"]["X-Auth-Token"] == SECRET and got["headers"]["X-Oaw-Delivery"] == "d" * 32
    date, raw = got["headers"]["X-Oaw-Date"], got["body"].encode()
    assert (
        got["headers"]["X-Oaw-Signature"]
        == "sha256=" + hmac.new(b"key", f"{date}.".encode() + raw, hashlib.sha256).hexdigest()
    )
    assert SECRET not in got["body"] and got["json"]["delivery"] == "d" * 32

    basic = Remote({**HOOK, "auth_user": "oaw", "auth_env": "A"}, {"U": server.url + "/x", "A": "pä ss:word"})
    basic.notice("t", ["l"])
    kind, _, value = server.requests[1]["headers"]["Authorization"].partition(" ")
    assert kind == "Basic" and base64.b64decode(value).decode() == "oaw:pä ss:word"
    assert not [k for k in server.requests[1]["headers"] if k.lower().startswith("x-oaw-s")]  # no key, no signature

    bearer = Remote({**HOOK, "auth_header": "authorization", "auth_env": "A"}, {"U": server.url, "A": "Bearer abc"})
    bearer.notice("t", ["l"])
    assert server.requests[2]["headers"]["Authorization"] == "Bearer abc"


@pytest.mark.parametrize("value", ["a\r\nX-Injected: 1", "a\nb", "a\x00b", "", "ñandú", "a" * 5000, "\tx"])
def test_a_value_that_would_break_the_request_is_never_sent(server: Server, value: str) -> None:
    for cfg in ({**HOOK, "auth_header": "X-Key", "auth_env": "A"}, {**HOOK, "auth_user": "oaw", "auth_env": "A"}):
        if "auth_user" in cfg and value == "ñandú":
            continue  # a Basic password is encoded: any printable character is fine in it
        with pytest.raises(ConfigError) as e:
            Remote(cfg, {"U": server.url, "A": value})
        assert not value or value not in str(e.value) + public_message(e.value)
    assert server.requests == []


def test_the_secret_is_in_no_error_and_no_log(server: Server, caplog: Any) -> None:
    server.responds = lambda p: (401, {"error": f"bad header {p['headers'].get('X-Key')}"})
    channel = Remote({**HOOK, "auth_header": "X-Key", "auth_env": "A"}, {"U": server.url + "/x", "A": SECRET})
    with caplog.at_level(logging.DEBUG), pytest.raises(OAWError) as e:
        channel.notice("t", ["l"])
    assert server.requests[0]["headers"]["X-Key"] == SECRET
    assert SECRET not in caplog.text + str(e.value) + public_message(e.value) + repr(e.value)
    assert not any(SECRET in str(v) for v in vars(channel.http).values())


# --- the console ----------------------------------------------------------------------------------------------------


def _channels(soc: SetupSession) -> list[dict[str, Any]]:
    db = soc.db()
    try:
        return list(json.loads(db.db.execute("SELECT notifications FROM tenants WHERE id='acme'").fetchone()[0]))
    finally:
        db.close()


def _everything_said(soc: SetupSession, caplog: Any) -> str:
    """Every place a secret could leak to: the API, both audit logs, the log, and the database itself."""
    admin = soc.nav("admin")
    said = [json.dumps(admin.get(path)[1]) for path in ("/api/tenants", "/api/audit", "/api/session", "/api/health")]
    db = soc.db()
    try:
        said += ["\n".join(db.db.iterdump()), caplog.text]
    finally:
        db.close()
    return "\n".join(said)


def test_saving_a_webhook_with_events_and_a_header(soc: SetupSession, server: Server, caplog: Any) -> None:
    admin = soc.nav("admin")
    hook = {"type": "webhook", "url": server.url + "/soar?k=1", "allow_http": True}
    with caplog.at_level(logging.DEBUG):
        asked = {**hook, "events": ["alert.created", "alert.closed", "rule.withdrawn"],
                 "auth_header": "X-Auth-Token", "auth_secret": SECRET}  # fmt: skip
        assert admin.post("/api/tenants/acme", {"notifications": [asked]}) == (200, {"ok": True})
        (stored,) = _channels(soc)
        assert stored == {
            "type": "webhook", "events": ["alert.created", "alert.closed", "rule.withdrawn"], "allow_http": True,
            "url_env": "OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_URL", "auth_header": "X-Auth-Token",
            "auth_env": "OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_AUTH",
        }  # fmt: skip
        assert f"OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_AUTH={SECRET}" in (soc.folder / "secrets.env").read_text()
        (shown,) = admin.get("/api/tenants")[1]["tenants"][0]["notifications"]
        assert shown == {
            "type": "webhook", "signed": False, "ca": "", "allow_http": True, "configured": True, "auth": "header",
            "auth_header": "X-Auth-Token", "auth_user": "", "events": ["alert.created", "alert.closed", "rule.withdrawn"],
        }  # fmt: skip
        # an analyst sees that it authenticates, not how
        (seen,) = soc.nav("ana").get("/api/tenants")[1]["tenants"][0]["notifications"]
        assert seen["auth"] == "header" and "auth_header" not in seen and "auth_user" not in seen
        # nothing said: everything stays, the secret too
        untouched = {"type": "webhook", "allow_http": True}
        assert admin.post("/api/tenants/acme", {"notifications": [untouched]})[0] == 200
        assert _channels(soc) == [stored]
        # the secret goes wherever the channel points: it is never kept across a change of address
        moved = admin.post("/api/tenants/acme", {"notifications": [{**hook, "url": server.url + "/other"}]})
        assert moved[0] == 422 and moved[1]["code"] == "channel_auth_secret_again" and _channels(soc) == [stored]
        # Basic, with the secret typed again
        basic = {**hook, "auth_user": "oaw", "auth_secret": SECRET + "-2"}
        assert admin.post("/api/tenants/acme", {"notifications": [basic]})[0] == 200
        (stored,) = _channels(soc)
        assert stored["auth_user"] == "oaw" and "auth_header" not in stored and "events" in stored
        assert admin.get("/api/tenants")[1]["tenants"][0]["notifications"][0]["auth"] == "basic"
        for bad in ({"auth_header": "Host", "auth_secret": "x"}, {"auth_header": "X-Forwarded-For", "auth_secret": "x"},
                    {"auth_user": "a:b", "auth_secret": "x"}, {"auth_header": "X-Key"}, {"auth_secret": 5},
                    {"events": []}, {"events": ["notice"]}, {"events": ["alert.nope"]}, {"events": "alert.created"},
                    {"auth_header": "X-K", "auth_user": "u", "auth_secret": "x"}, {"password": "x"}):  # fmt: skip
            r = admin.post("/api/tenants/acme", {"notifications": [{**hook, **bad}]})
            assert r[0] == 422, bad
        assert _channels(soc) == [stored]
        said = _everything_said(soc, caplog)
        assert SECRET not in said and "/soar?k=1" not in said
        audit = json.dumps(admin.get("/api/audit")[1]["administration"])
        assert "new webhook authentication secret" in audit and "webhook authentication header" in audit
        # removing it removes its secret from the file
        assert admin.post("/api/tenants/acme", {"notifications": [{**untouched, "auth_secret": ""}]})[0] == 200
        (stored,) = _channels(soc)
        assert not {"auth_env", "auth_user", "auth_header"} & set(stored)
        assert "WEBHOOK_AUTH" not in (soc.folder / "secrets.env").read_text()


def test_the_default_events_are_stored_as_before(soc: SetupSession) -> None:
    """A form saved without touching the checkboxes leaves the channel exactly as 0.10 stored it."""
    admin = soc.nav("admin")
    as_0_10 = [{"type": "slack", "url_env": "OAW_SECRET_ACME_NOTIFICATION_SLACK_URL"}]
    assert (
        admin.post("/api/tenants/acme", {"notifications": [{"type": "slack", "url": "https://hooks.example/a"}]})[0]
        == 200
    )
    assert _channels(soc) == as_0_10
    tenant_default = [e for e in DEFAULT_EVENTS if e != "notice"]
    shown = admin.get("/api/tenants")[1]["tenants"][0]["notifications"][0]
    assert shown["events"] == tenant_default and "auth" not in shown
    assert (
        admin.post("/api/tenants/acme", {"notifications": [{"type": "slack", "events": tenant_default[::-1]}]})[0]
        == 200
    )
    assert _channels(soc) == as_0_10
    only = {"type": "slack", "events": ["rule.applied", "alert.created"]}
    assert admin.post("/api/tenants/acme", {"notifications": [only]})[0] == 200
    assert _channels(soc) == [
        {"type": "slack", "events": ["alert.created", "rule.applied"], "url_env": as_0_10[0]["url_env"]}
    ]
    assert (
        admin.post("/api/tenants/acme", {"notifications": [{"type": "slack"}]})[0] == 200
    )  # an older client of the API
    assert _channels(soc)[0]["events"] == ["alert.created", "rule.applied"]
    session = admin.get("/api/session")[1]
    assert "email" in session["notification_types"] and "notice" not in session["notification_events"]
    assert set(session["notification_events"]) >= {"alert.created", "alert.closed", "rule.applied", "rule.withdrawn"}


def test_a_test_event_from_the_console(soc: SetupSession, server: Server, caplog: Any) -> None:
    admin, ana = soc.nav("admin"), soc.nav("ana")
    path = "/api/tenants/acme/notifications/webhook/test"
    assert admin.post(path)[0] == 404  # no such channel yet
    hook = {"type": "webhook", "url": server.url + "/soar", "allow_http": True, "signature": "key",
            "auth_header": "X-Auth-Token", "auth_secret": SECRET, "events": ["alert.closed"]}  # fmt: skip
    assert admin.post("/api/tenants/acme", {"notifications": [hook]})[0] == 200
    with caplog.at_level(logging.DEBUG):
        status, r = admin.post(path)
    assert status == 200 and r["ok"] and r["status"] == 200 and r["error"] == ""
    (got,) = server.requests
    assert got["path"] == "/soar" and got["headers"]["X-Auth-Token"] == SECRET
    assert (
        got["headers"]["X-Oaw-Delivery"] == got["json"]["delivery"] == r["delivery"]
        and "X-Oaw-Signature" in got["headers"]
    )
    body = got["json"]
    assert body["event"] == "notice" and body["schema"] == 1 and body["title"] == "[Open Autonomous WAF] ACME"
    assert "test event" in body["detail"][0] and "Nothing happened" in body["detail"][0]
    # what the receiver answers is shown where it was asked, and is neither stored as a failure nor retried
    server.responds = lambda p: (403, {"error": "no"})
    status, r = admin.post(path)
    assert status == 200 and not r["ok"] and r["error_code"] == "remote_rejects_credentials" and "403" in r["error"]
    assert admin.get("/api/tenants")[1]["tenants"][0]["health"]["notifications"] == []
    assert len(server.requests) == 2 and server.requests[1]["json"]["delivery"] != body["delivery"]
    # only an administrator, never a token, and only so often
    assert ana.post(path)[0] == 403 and soc.nav().post(path)[0] == 401
    assert admin.post("/api/tenants/acme/notifications/console/test")[0] == 404
    assert admin.post("/api/tenants/acme/notifications/..%2fx/test")[0] == 404
    assert admin.post("/api/tenants/nobody/notifications/webhook/test")[0] == 404
    assert admin.post(path, {"url": "https://elsewhere.example"})[0] == 422  # nothing typed here is used
    tried = [admin.post(path)[0] for _ in range(8)]
    assert 429 in tried and tried.count(200) <= 6
    audit = json.dumps(admin.get("/api/audit")[1]["administration"])
    assert '"test"' in audit and SECRET not in audit + caplog.text + json.dumps(r)


def test_a_test_event_obeys_the_destination_rules(soc: SetupSession, server: Server) -> None:
    admin = soc.nav("admin")
    port = server.url.rpartition(":")[2]
    for private in ("http://10.0.0.8/x", "http://169.254.169.254/latest", f"http://127.0.0.2:{port}/x"):
        r = admin.post(
            "/api/tenants/acme", {"notifications": [{"type": "webhook", "url": private, "allow_http": True}]}
        )
        assert r[0] == 422, private
    hook = {"type": "webhook", "url": server.url + "/soar", "allow_http": True}
    assert admin.post("/api/tenants/acme", {"notifications": [hook]})[0] == 200
    # the address changes under the channel (somebody edits the file, or the name now resolves elsewhere)
    secrets_file = soc.folder / "secrets.env"
    secrets_file.write_text(secrets_file.read_text().replace("127.0.0.1", "127.0.0.2"))
    status, r = admin.post("/api/tenants/acme/notifications/webhook/test")
    assert (status == 200 and not r["ok"] and r["error_code"] == "channel_error") or r[
        "error_code"
    ] == "connection_not_allowed"
    assert server.requests == [] and "127.0.0.2" in r["error"]
    # and the same function, with no network to allow anything internal
    with pytest.raises(OAWError):
        send_test({**HOOK}, {"U": server.url}, Network(), "t", "x")
    assert server.requests == []
    assert send_test({**HOOK}, {"U": server.url}, Network(("127.0.0.1",)), "t", "x")[1] == 200


def test_email_from_the_console(soc: SetupSession, caplog: Any) -> None:
    admin, sink = soc.nav("admin"), Sink("starttls", {"oaw": "smtp-pass-only-for-tests"})
    (soc.folder / "ca").mkdir(exist_ok=True)
    shutil.copy(CERT, soc.folder / "ca" / "smtp.pem")
    try:
        mail = {"type": "email", "host": "127.0.0.1", "port": sink.port, "tls": "starttls", "ca": "smtp.pem",
                "from": "oaw@example.com", "to": ["soc@example.com", "duty@example.com"], "user": "oaw",
                "password": "smtp-pass-only-for-tests", "events": ["alert.created", "alert.closed"]}  # fmt: skip
        with caplog.at_level(logging.DEBUG):
            assert admin.post("/api/tenants/acme", {"notifications": [mail]}) == (200, {"ok": True})
            (stored,) = _channels(soc)
            assert stored["password_env"] == "OAW_SECRET_ACME_NOTIFICATION_EMAIL_PASSWORD" and "password" not in stored
            assert (stored["tls"], stored["port"], stored["to"]) == ("starttls", sink.port, mail["to"])
            (shown,) = admin.get("/api/tenants")[1]["tenants"][0]["notifications"]
            assert (
                shown["has_password"]
                and shown["configured"]
                and shown["host"] == "127.0.0.1"
                and shown["to"] == mail["to"]
            )
            (seen,) = soc.nav("ana").get("/api/tenants")[1]["tenants"][0]["notifications"]
            assert not {"host", "to", "from", "user", "port"} & set(seen) and seen["type"] == "email"
            status, r = admin.post("/api/tenants/acme/notifications/email/test")
            assert status == 200 and r["ok"] and r["status"] == 250, r
            (got,) = sink.messages
            assert got["secure"] and got["user"] == "oaw" and got["to"] == mail["to"]
            assert got["mail"]["X-OAW-Delivery"] == r["delivery"] and got["mail"]["Subject"].startswith("OAW notice: ")
            # the password is kept while nothing about the server changes, and asked again when it does
            same = {k: v for k, v in mail.items() if k != "password"}
            assert admin.post("/api/tenants/acme", {"notifications": [{**same, "to": ["new@example.com"]}]})[0] == 200
            assert _channels(soc)[0]["password_env"] == stored["password_env"]
            for moved in ({"host": "localhost"}, {"port": 2525}, {"tls": "implicit"}, {"user": "other"}, {"ca": ""}):
                r2 = admin.post("/api/tenants/acme", {"notifications": [{**same, **moved}]})
                assert r2[0] == 422 and r2[1]["code"] == "email_password_again", moved
            for bad in ({"tls": "none"}, {"to": []}, {"to": ["a@b.example\r\nBcc: x@y.example"]}, {"from": "Evil <a@b.example>"},
                        {"host": "10.0.0.9"}, {"host": "169.254.169.254"}, {"host": "bad host"}, {"port": 0},
                        {"to": ["a@b.example"] * 2}, {"to": [f"u{i}@b.example" for i in range(21)]}, {"url": "https://x.example"}):  # fmt: skip
                r2 = admin.post("/api/tenants/acme", {"notifications": [{**mail, **bad}]})
                assert r2[0] == 422, bad
            said = _everything_said(soc, caplog)
        assert "smtp-pass-only-for-tests" not in said
        # without the password in the file the console says the channel is incomplete
        assert (
            admin.post("/api/tenants/acme", {"notifications": [{**mail, "tls": "none", "allow_plain": True}]})[0] == 200
        )
        assert _channels(soc)[0]["allow_plain"] is True
    finally:
        sink.close()


def test_closing_as_a_known_actor_says_so(soc: SetupSession) -> None:
    """From the console, through its own route: the event carries how, and the history keeps its translation code."""
    db = soc.db()
    inv = Inventory(db)
    inv.add_connection("acme", "logs", "file", {"path": "x"})
    inv.add_service("acme", "web", {"connection": "logs", "waf": "aws"})
    rule = Rule.of({"asn": 64500})
    pid = db.create_proposal("acme/web", 600, "alert_with_rule", "f", rule, {"measurements": {}}, tenant="acme")
    db.close()
    body = {
        "asn": 64500,
        "note": "our monitoring " * 60,
        "expires": time.strftime("%Y-%m-%d", time.gmtime(time.time() + 86_400 * 30)),
    }
    r = soc.nav("ana").post(f"/api/proposals/{pid}/known-actor", body)
    db = soc.db()
    try:
        if r[0] != 200:  # the note is too long for the actor: a short one, the point is the event
            r = soc.nav("ana").post(f"/api/proposals/{pid}/known-actor", {**body, "note": "our monitoring"})
        assert r[0] == 200, r
        (event,) = db.db.execute("SELECT event, data FROM outbox").fetchall()
        assert event["event"] == "alert.closed" and json.loads(event["data"])["how"] == "known_actor"
        assert json.loads(db.audit(pid)[-1]["detail"])["code"] == "history_known_actor"
    finally:
        db.close()
