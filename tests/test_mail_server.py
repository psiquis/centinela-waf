"""The mail server of the platform: set once, used by every email notification without a ``host`` of its own."""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from typing import Any

import pytest

from oaw.config import parse_config
from oaw.errors import ConfigError
from oaw.mail import with_server
from oaw.notifications import channel_key
from tests.smtp_sink import CERT, Sink
from tests.test_channels import _channels, soc  # noqa: F401  (a fixture)
from tests.test_server import PASSWORD as ADMIN_PASSWORD

SMTP_PASSWORD = "smtp-pass-only-for-tests"


@pytest.fixture
def sink() -> Iterator[Sink]:
    s = Sink("starttls", {"oaw": SMTP_PASSWORD})
    yield s
    s.close()


@pytest.fixture
def platform(soc: Any, sink: Sink) -> Any:  # noqa: F811
    (soc.folder / "ca").mkdir(exist_ok=True)
    shutil.copy(CERT, soc.folder / "ca" / "smtp.pem")
    admin = soc.nav("admin")
    server = {"host": "127.0.0.1", "port": sink.port, "tls": "starttls", "ca": "smtp.pem", "user": "oaw",
              "password": SMTP_PASSWORD, "from": "oaw@example.com", "from_name": "SOC"}  # fmt: skip
    return soc, admin, server


def save(admin: Any, server: dict[str, Any]) -> tuple[int, Any]:
    return admin.post("/api/mail-server", {**server, "current_password": ADMIN_PASSWORD})  # type: ignore[no-any-return]


def remove(admin: Any) -> tuple[int, Any]:
    return admin.post("/api/mail-server/remove", {"current_password": ADMIN_PASSWORD})  # type: ignore[no-any-return]


CLIENT = {"type": "email", "to": ["soc@example.com"]}


def test_set_once_and_used_by_a_client(platform: Any, sink: Sink) -> None:
    soc, admin, server = platform  # noqa: F811
    assert admin.get("/api/mail-server")[1] == {"server": None, "source": "none", "used_by": []}
    status, r = admin.post("/api/tenants/acme", {"notifications": [CLIENT]})
    assert status == 422 and "no mail server" in r["error"].lower()
    assert admin.post("/api/mail-server", server)[1]["code"] == "current_password_required"
    assert save(admin, server) == (200, {"ok": True})
    assert admin.post("/api/tenants/acme", {"notifications": [CLIENT]}) == (200, {"ok": True})
    assert _channels(soc) == [CLIENT]  # nothing of the server is copied to the client
    got = admin.get("/api/mail-server")[1]
    assert got["source"] == "console" and got["used_by"] == ["acme"] and got["server"]["has_password"]
    assert SMTP_PASSWORD not in json.dumps(got) and SMTP_PASSWORD not in json.dumps(admin.get("/api/audit")[1])
    assert admin.get("/api/session")[1]["mail_server"] is True
    status, r = admin.post("/api/tenants/acme/notifications/email/test", {})
    assert status == 200 and r["ok"], r
    status, r = admin.post("/api/mail-server/test", {"to": "me@example.com"})
    assert status == 200 and r["ok"], r
    assert [m["to"] for m in sink.messages] == [["soc@example.com"], ["me@example.com"]]
    assert "SOC" in str(sink.messages[0]["mail"]["From"])  # the sender name of the platform


def test_only_administrators_and_it_stays_while_used(platform: Any) -> None:
    soc, admin, server = platform  # noqa: F811
    assert save(admin, server)[0] == 200
    ana = soc.nav("ana")
    assert ana.get("/api/mail-server")[0] == 403 and ana.post("/api/mail-server/test", {"to": "a@b.example"})[0] == 403
    assert admin.post("/api/tenants/acme", {"notifications": [CLIENT]})[0] == 200
    status, r = remove(admin)
    assert status == 422 and r["code"] == "mail_server_in_use" and "acme" in r["error"]
    assert admin.post("/api/tenants/acme", {"notifications": []})[0] == 200
    assert "OAW_SECRET__MAIL_SERVER" in (soc.folder / "secrets.env").read_text()
    assert remove(admin) == (200, {"ok": True})
    assert "OAW_SECRET__MAIL_SERVER" not in (soc.folder / "secrets.env").read_text()
    assert admin.get("/api/mail-server")[1]["source"] == "none"


def test_the_password_is_not_carried_to_another_server(platform: Any) -> None:
    _, admin, server = platform
    assert save(admin, server)[0] == 200
    kept = {k: v for k, v in server.items() if k != "password"}
    assert save(admin, kept)[0] == 200 and admin.get("/api/mail-server")[1]["server"]["has_password"]
    status, r = save(admin, {**kept, "host": "localhost"})
    assert status == 422 and r["code"] == "email_password_again"
    assert admin.get("/api/mail-server")[1]["server"]["host"] == "127.0.0.1"


def test_a_client_with_its_own_server_gets_nothing_of_the_platform(platform: Any) -> None:
    _, admin, server = platform
    assert save(admin, server)[0] == 200
    own = {**CLIENT, "host": "mail.example.org", "from": "x@example.org", "user": "someone"}
    status, r = admin.post("/api/tenants/acme", {"notifications": [own]})
    assert status == 422 and r["code"] == "email_password_again"  # not the platform's password
    merged = with_server(own, {"host": "127.0.0.1", "password_env": "OAW_SECRET__MAIL_SERVER"})
    assert "password_env" not in merged and merged["host"] == "mail.example.org"


def test_in_the_server_file() -> None:
    soc_mode = {"mode": "soc"}
    server = {"host": "smtp.example.com", "from": "oaw@example.com"}
    client = {"type": "email", "to": ["soc@example.com"]}
    cfg = parse_config({**soc_mode, "mail_server": server, "notifications": [client]})
    assert cfg.mail_server["port"] == 587 and cfg.mail() == (cfg.mail_server, None)
    assert channel_key("global", client) == channel_key("global", cfg.notifications[0])
    for bad in (
        {"notifications": [client]},  # no server for it
        {"mail_server": {**server, "to": ["a@example.com"]}},
        {"mail_server": {"from": "oaw@example.com"}},
        {"mail_server": server, "notifications": [{**client, "user": "u", "password_env": "P"}]},
    ):
        with pytest.raises(ConfigError):
            parse_config({**soc_mode, **bad})
