"""Configuration, outgoing addresses, sessions, limits and server."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from centinela import web as web_server
from centinela.api import LoginAttempts, Rejection
from centinela.auth import Auth
from centinela.compilers import action_of, validate_options
from centinela.config import parse_config
from centinela.errors import CentinelaError, ConfigError, ExternalServiceError
from centinela.http import Client, Network, check_destination, validate_url
from centinela.model import Rule
from centinela.store import Store
from tests.test_server import PASSWORD, set_up

T = 1_800_000_000


# --- points 1 and 4: WAF options -------------------------------------------------


@pytest.mark.parametrize(("waf", "options"), [
    ("aws", {"priority": "1"}), ("aws", {"priority": -1}), ("cloudflare", {"action": "skip"}),
    ("cloudflare", {"other": 1}), ("akamai", {"asn_lists": {"x": "y"}}), ("f5_xc", {"action": "ALLOW"}),
])  # fmt: skip
def test_waf_options_are_closed(waf: str, options: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        validate_options(waf, options)


def test_default_action_has_the_lowest_impact() -> None:
    assert action_of("cloudflare", {}) == "log" and action_of("f5_xc", {}) == "NEXT_POLICY"


def service(**more: Any) -> dict[str, Any]:
    web = {"waf": "cloudflare", "source": {"type": "file", "path": "x"}, **more}
    return {"services": {"web": web}}


def test_blocking_requires_explicit_permission() -> None:
    with pytest.raises(ConfigError, match="allow_block"):
        parse_config(service(waf_options={"action": "block"}))
    s = parse_config(service(waf_options={"action": "block"}, allow_block=True)).services["web"]
    assert s.allow_block and not s.allow_apply


# --- point 8: outgoing addresses -------------------------------------------------


@pytest.mark.parametrize("url", ["https://a.example/x#y", "https://a.example/x?y=1", "https://u:p@a.example/"])
def test_urls_with_query_or_fragment_are_rejected(url: str) -> None:
    with pytest.raises((ConfigError, ValueError)):
        validate_url(url, False)


def test_channels_do_allow_query_strings() -> None:
    validate_url("https://a.example/hook?sig=abc", False, query=True)


@pytest.mark.parametrize("url", [
    "https://169.254.169.254/x", "https://[fe80::1]/", "https://127.0.0.1/", "https://10.1.2.3/",
    "https://[::1]/", "https://[::ffff:169.254.169.254]/", "https://localhost/",
])  # fmt: skip
def test_internal_destinations_closed(url: str) -> None:
    with pytest.raises(ExternalServiceError):
        check_destination(url, Network())


def test_allow_list_opens_private_ranges_but_never_metadata() -> None:
    network = Network(("10.0.0.0/8", "169.254.0.0/16"))
    check_destination("https://10.1.2.3/", network)
    with pytest.raises(ExternalServiceError):
        check_destination("https://169.254.169.254/", network)


def test_external_error_text_is_not_echoed_and_does_not_split_the_log(server: Any, caplog: Any) -> None:
    server.responds = lambda _: (403, {"error": "zebra-detail\nERROR made-up"})
    with pytest.raises(ExternalServiceError) as e:
        Client(server.url, allow_http=True, rejection="Check the token.").json("GET", "/x")
    assert "403" in e.value.public and "Check the token." in e.value.public
    assert "zebra" not in e.value.public and "zebra" not in str(e.value)
    assert not any("\n" in r.getMessage() for r in caplog.records)


def test_huge_response_is_cut(server: Any, monkeypatch: Any) -> None:
    from centinela import http as module

    monkeypatch.setattr(module, "MAX_RESPONSE", 1_000)
    server.responds = lambda _: (200, {"x": "a" * 5_000})
    with pytest.raises(ExternalServiceError):
        Client(server.url, allow_http=True).json("GET", "/x")


# --- points 7 and 10, C19: logging in --------------------------------------------


@pytest.fixture
def auth(tmp_path: Path) -> Any:
    db = Store(tmp_path / "a.db")
    a = Auth(db)
    a.add_user("ana", PASSWORD, "admin")
    yield a
    db.close()


def test_isolated_failures_expire(auth: Auth) -> None:
    for i in range(8):
        assert auth.log_in("ana", "mala mala mala", T + i * 1_000) is None
    assert auth.log_in("ana", PASSWORD, T + 9_000)


def test_new_password_must_be_different(auth: Auth) -> None:
    token = auth.log_in("ana", PASSWORD, T)
    assert token
    with pytest.raises(CentinelaError, match="different"):
        auth.change_own_password("ana", PASSWORD, PASSWORD, token, T)


def test_lower_cost_password_hash_is_rehashed(auth: Auth) -> None:
    import hashlib

    shift_list = b"s" * 16
    old = hashlib.scrypt(PASSWORD.encode(), salt=shift_list, n=2**15, r=8, p=1, maxmem=2**26)
    auth.db.db.execute("UPDATE users SET password_hash=?", (f"scrypt$32768$8$1${shift_list.hex()}${old.hex()}",))
    assert auth.log_in("ana", PASSWORD, T)
    assert auth.db.db.execute("SELECT password_hash FROM users").fetchone()[0].startswith("scrypt$131072$")
    assert auth.log_in("ana", PASSWORD, T)


def test_idle_session_is_closed(auth: Auth) -> None:
    a, b = (auth.log_in("ana", PASSWORD, T) or "" for _ in range(2))
    for minute in range(10, 130, 10):
        assert auth.session(a, T + minute * 60, idle_limit=60)
        # what the page asks on its own does not count as use
        auth.session(b, T + minute * 60, idle_limit=60, activity=False)
    assert auth.session(b, T + 121 * 60, idle_limit=60) is None
    assert auth.session(a, T + 12 * 3_600, idle_limit=60) is None  # the absolute limit still applies


def test_limit_does_not_reject_a_correct_login(monkeypatch: Any) -> None:
    attempts = LoginAttempts()
    for i in range(40):  # many failures from one address with different users
        with attempts.turn("1.1.1.1", f"u{i}") as failure:
            failure()
    with attempts.turn("1.1.1.1", "ana"):
        pass
    for _ in range(5):
        with attempts.turn("1.1.1.1", "eva") as failure:
            failure()
    with pytest.raises(Rejection), attempts.turn("1.1.1.1", "eva"):
        pass
    with attempts.turn("2.2.2.2", "eva"):  # from an address without failures, nothing is delayed
        pass


# --- the server: points 2, 9, C14, C15, C26 --------------------------------------


@pytest.fixture
def soc(tmp_path: Path) -> Any:
    m = set_up(tmp_path)
    yield m
    m.soc.halt()


def test_health_503_without_watcher(soc: Any) -> None:
    status_code, r = soc.nav().get("/api/health")
    assert status_code == 503 and r["watcher"] is False and r["ok"] is False


def test_connection_is_reused(soc: Any) -> None:
    c = http.client.HTTPConnection("127.0.0.1", soc.port, timeout=10)
    for _ in range(3):
        c.request("GET", "/")
        r = c.getresponse()
        assert r.version == 11 and r.read() and r.getheader("Connection") != "close"
    c.close()


def test_trickled_request_is_cut(soc: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr(web_server, "REQUEST_DEADLINE", 1)
    with socket.create_connection(("127.0.0.1", soc.port), timeout=10) as s:
        s.sendall(b"GET / HTTP/1.1\r\n")
        start = time.monotonic()
        try:
            for _ in range(40):  # every chunk arrives in time, the whole does not
                time.sleep(0.2)
                s.sendall(b"X-A: 1\r\n")
        except OSError:
            pass
        assert time.monotonic() - start < 6


def test_queue_and_audit_pagination(soc: Any) -> None:
    db = soc.db()
    for i in range(5):
        pid = db.create_proposal("acme/web", i * 600, "alert_without_rule", str(i), None, {}, tenant="acme")
        db.note_event(pid, "ana", "assignee", "")
    db.close()
    admin = soc.nav("admin")
    r = admin.get("/api/queue?per_page=2&page=3")[1]
    assert (r["total"], len(r["proposals"]), r["page"]) == (5, 1, 3)
    r = admin.get("/api/audit?per_page=2")[1]
    assert r["total_decisions"] == 5 and len(r["decisions"]) == 2
    assert admin.get("/api/queue?per_page=0")[0] == 400 and admin.get("/api/queue?per_page=9999")[0] == 400


def test_note_limit(soc: Any) -> None:
    db = soc.db()
    pid = db.create_proposal("acme/web", 0, "alert_without_rule", "f", None, {}, tenant="acme")
    for _ in range(200):
        db.add_note(pid, "ana", "x")
    db.close()
    status_code, r = soc.nav("ana").post(f"/api/proposals/{pid}/note", {"text": "one more"})
    assert status_code == 422 and "maximum" in r["error"]


def test_failed_commit_rolls_the_secret_back(soc: Any, monkeypatch: Any) -> None:
    admin = soc.nav("admin")
    having = {"id": "s", "type": "splunk", "data": {"url": "https://siem.example"}, "secret": "old-secret"}
    assert admin.post("/api/tenants/acme/connections", having)[0] == 200
    file_path = soc.soc.api.live_cfg.secrets_file
    before = file_path.read_bytes()
    original = Store.transaction

    class Failure(Exception):
        pass

    from contextlib import contextmanager

    @contextmanager
    def breaks(self: Store) -> Any:
        out = not self.db.in_transaction
        with original(self):
            yield
            if out:
                raise Failure

    monkeypatch.setattr(Store, "transaction", breaks)
    assert admin.post("/api/tenants/acme/connections/s", {"secret": "new-secret"})[0] == 500
    assert file_path.read_bytes() == before


def test_connection_to_metadata_is_not_saved(soc: Any) -> None:
    having = {"id": "s", "type": "splunk", "data": {"url": "https://169.254.169.254"}, "secret": "x" * 8}
    status_code, r = soc.nav("admin").post("/api/tenants/acme/connections", having)
    assert status_code in (422, 502) and "is not allowed" in r["error"]


def test_graceful_stop_with_sigterm(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\n')
    record = tmp_path / "output"
    with record.open("w") as output:
        p = subprocess.Popen(
            [sys.executable, "-u", "-m", "centinela", "-c", str(path), "server", "--listen", "127.0.0.1:0"],
            stdout=output, stderr=subprocess.STDOUT,
        )  # fmt: skip
    try:
        limit = time.monotonic() + 30
        while not (port := re.search(r"http://127\.0\.0\.1:(\d+)/", record.read_text())):
            assert p.poll() is None and time.monotonic() < limit, record.read_text()
            time.sleep(0.1)
        c = http.client.HTTPConnection("127.0.0.1", int(port[1]), timeout=10)
        c.request("GET", "/api/health")
        assert json.loads(c.getresponse().read())["watcher"] is True
        p.send_signal(signal.SIGTERM)  # with an open connection waiting for another request
        assert p.wait(20) == 0
        assert "orderly shutdown" in record.read_text()
        c.close()
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


# --- C16: many rules -------------------------------------------------------------


def test_baseline_copes_with_thousands_of_rules(tmp_path: Path) -> None:
    db = Store(tmp_path / "m.db")
    with db.transaction():
        for i in range(2_000):
            rule = Rule.of({"asn": i + 1, "ua": "curl/", "path": f"/r{i}"})
            db.create_proposal("web", 0, "alert_with_rule", str(i), rule, {})
        db.db.execute("INSERT INTO windows (service,start,total,decision) VALUES ('web',600,3,'x')")
        for asn, path in ((1, "/r0"), (1, "/other"), (99_999, "/r0")):
            db.db.execute("INSERT INTO traffic VALUES ('web',600,'',?,'|curl/|','GET',?,1,0,0,0)", (asn, path))
    base = db.baseline("web", 1_200, 7)
    assert base.total == 2
    db.close()


# --- C28: the pages, without a browser -------------------------------------------


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_page_javascript_can_be_parsed(tmp_path: Path, page: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    html = resources.files("centinela").joinpath(page).read_text(encoding="utf-8")
    pieces = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S)
    assert pieces
    for i, js in enumerate(pieces):
        file_path = tmp_path / f"{i}.js"
        file_path.write_text(js, encoding="utf-8")
        r = subprocess.run([node, "--check", str(file_path)], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
