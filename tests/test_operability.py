"""What keeps a deployment running and tells its operator the truth: liveness apart from the state of each service,
a watcher that is alive while it works, alerts and rules that are never lost in silence, failures that reach the log
and work per request that does not grow with the history."""

# ruff: noqa: F811 - the fixtures of other test modules are imported and then named as arguments

from __future__ import annotations

import errno
import json
import logging
import re
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from oaw import api as api_module
from oaw import store as store_module
from oaw.api import Quota
from oaw.cli import main
from oaw.config import load
from oaw.errors import ExternalServiceError, NotFoundError, OAWError, log_detail
from oaw.inventory import Inventory, soc_config
from oaw.model import Rule
from oaw.notifications import ConsoleChannel
from oaw.service import LATE_WITHDRAWAL, Core
from oaw.store import APPROVED, EXPIRED, PENDING, SCHEMA, Store
from oaw.watcher import NO_PASS, LiveConfig, Watcher
from tests.test_review_cycle import ZONE_RE, Waf, actions, proposes, record
from tests.test_review_cycle import set_up as local  # noqa: F401 - a fixture
from tests.test_review_cycle import soc as soc_inventory
from tests.test_server import DATA, SetupSession, soc  # noqa: F401 - "soc" is a fixture

ROOT = Path(__file__).parent.parent


# --- liveness is not readiness ---------------------------------------------------


def local_toml(tmp_path: Path) -> list[str]:
    toml = tmp_path / "c.toml"
    toml.write_text(
        f'database = "{tmp_path}/c.db"\n[services.shop]\nwaf = "aws"\n'
        f'[services.shop.source]\ntype = "file"\npath = "{tmp_path}/t.jsonl"\n'
    )
    return ["-c", str(toml)]


def test_live_health_says_nothing_about_the_services(tmp_path: Path, capsys: Any) -> None:
    x = local_toml(tmp_path)
    assert main([*x, "health"]) == 1 and "no processed windows" in capsys.readouterr().out
    assert main([*x, "health", "--live"]) == 1 and "NOT ALIVE: no process" in capsys.readouterr().out
    db = Store(tmp_path / "c.db")
    db.beat()
    # the service is exactly as it was: without a window, as while it loads its history
    assert main([*x, "health", "--live"]) == 0 and capsys.readouterr().out.startswith("alive: ")
    assert main([*x, "health"]) == 1
    db.beat(int(time.time()) - 1_000)
    assert main([*x, "health", "--live"]) == 1
    assert re.search(r"100[0-5] s ago", capsys.readouterr().out)  # the clock moves while the test runs


def test_live_health_survives_a_client_that_is_badly_configured(tmp_path: Path, capsys: Any) -> None:
    toml = tmp_path / "s.toml"
    toml.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\n')
    db = Store(tmp_path / "s.db")
    inv = Inventory(db)
    inv.add_tenant("acme", "ACME")
    inv.add_connection("acme", "logs", "file", {"path": "x"})
    inv.add_service("acme", "web", {"connection": "logs", "waf": "aws"})
    db.db.execute("UPDATE services SET config='{}'")
    db.beat()
    assert main(["-c", str(toml), "health"]) == 1 and "acme/web: FAIL" in capsys.readouterr().out
    assert main(["-c", str(toml), "health", "--live"]) == 0


def test_live_health_can_ask_the_server_itself(soc: SetupSession, tmp_path: Path, capsys: Any) -> None:
    x = ["-c", str(soc.folder / "oaw.toml"), "health", "--live", "--url"]
    # the fixture serves without a watcher: it answers, with 503
    assert main([*x, f"http://127.0.0.1:{soc.port}"]) == 1 and "answers 503" in capsys.readouterr().out
    soc.soc.watcher.start_up()
    assert main([*x, f"http://127.0.0.1:{soc.port}"]) == 0 and "answers 200" in capsys.readouterr().out
    assert main([*x, "http://127.0.0.1:1"]) == 1 and "does not answer" in capsys.readouterr().out
    assert main([*x, "ftp://127.0.0.1"]) == 2


def test_the_container_checks_liveness_only() -> None:
    check = next(x for x in (ROOT / "Dockerfile").read_text().splitlines() if x.startswith("HEALTHCHECK"))
    assert '"health", "--live"' in check and "--start-period=30m" not in check
    compose = (ROOT / "compose.yaml").read_text()
    assert '["CMD", "oaw", "health", "--live", "--url", "http://127.0.0.1:8765"]' in compose
    assert "health --live" in (ROOT / "docs/soc.md").read_text()


# --- the watcher is alive while it works -----------------------------------------


class Clock:
    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t


def test_watcher_is_alive_through_a_pass_longer_than_its_limit(tmp_path: Path, monkeypatch: Any) -> None:
    configuration, db = soc_inventory(tmp_path, "")
    inv = Inventory(db)
    for name in ("b", "c", "d"):
        inv.add_service("acme", name, {"connection": "logs", "waf": "aws"})
    clock, watcher, silences = Clock(), Watcher(configuration), list[float]()

    class Slow:
        """A SIEM that takes 100 seconds to return each window."""

        def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
            clock.t += 100
            silences.append(clock.t - watcher._heartbeat)
            assert watcher.progress()["pass_in_progress"]
            yield record()

    monkeypatch.setattr(time, "monotonic", clock)
    monkeypatch.setattr(Core, "source", lambda self, s: Slow())
    watcher._heartbeat = clock.t
    start = clock.t
    watcher.pass_no(db)
    assert clock.t - start > NO_PASS, "the pass has to outlast the limit for this to prove anything"
    assert max(silences) < NO_PASS / 2  # never looked stopped: each window read is a sign of progress
    state = watcher.progress()
    assert not state["pass_in_progress"] and state["last_pass_seconds_ago"] == 0
    assert abs((db.last_beat() or 0) - time.time()) < 60  # and another process can read that it advances
    db.close()


def test_watcher_whose_every_pass_fails_is_not_alive(tmp_path: Path, monkeypatch: Any, caplog: Any) -> None:
    configuration, db = soc_inventory(tmp_path, "")
    db.close()
    clock, watcher, passes = Clock(), Watcher(configuration), list[int]()
    monkeypatch.setattr(time, "monotonic", clock)

    def fails(self: Watcher, db: Store) -> float:
        passes.append(1)
        clock.t += 400
        if len(passes) == 4:
            self._stop.set()
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Watcher, "_pass", fails)
    monkeypatch.setattr(watcher.wake, "wait", lambda pause: None)
    watcher._heartbeat = clock.t
    with caplog.at_level(logging.ERROR):
        watcher._loop()
    # it started a pass a moment ago, and yet no pass has ended well for more than the limit
    assert len(passes) == 4 and clock.t - watcher._heartbeat < NO_PASS and not watcher.advancing()
    assert "failed cycle (OperationalError: database is locked)" in caplog.text
    check = Store(tmp_path / "s.db")
    assert check.last_beat() is not None and time.time() - (check.last_beat() or 0) < 60
    check.close()
    watcher._failing_since = None
    assert watcher.advancing()


def test_watcher_passes_its_heartbeat_to_the_cycle(tmp_path: Path, monkeypatch: Any) -> None:
    configuration, db = soc_inventory(tmp_path, "")
    watcher, seen = Watcher(configuration), list[Any]()
    monkeypatch.setattr(Core, "cycle", lambda self, *a, **k: seen.append(k["heartbeat"]) or 0)
    watcher.pass_no(db)
    assert seen == [watcher._beat]
    db.close()


# --- alerts of a service that is no longer configured ----------------------------


def soc_core(tmp_path: Path, monkeypatch: Any) -> tuple[Core, list[Any]]:
    path = tmp_path / "c.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/c.db"\n')
    db = Store(tmp_path / "c.db")
    inv = Inventory(db)
    inv.add_tenant("acme", "ACME")
    inv.add_connection("acme", "logs", "file", {"path": "x"})
    inv.add_service("acme", "web", {"connection": "logs", "waf": "aws"})
    sent: list[Any] = []
    monkeypatch.setattr(ConsoleChannel, "send", lambda _, p, rule: sent.append((p["id"], p["status"])))
    monkeypatch.setattr(ConsoleChannel, "notice", lambda _, title, lines: sent.append(("notice", lines[0])))
    return Core(soc_config(load(path), db), {}, store=db), sent


def test_alerts_of_a_removed_service_do_not_keep_the_health_bad(tmp_path: Path, monkeypatch: Any) -> None:
    c, sent = soc_core(tmp_path, monkeypatch)
    rule = Rule.of({"asn": 64500})
    waiting = c.db.create_proposal("acme/old", 600, "with_rule", "f", rule, DATA, tenant="acme")
    over = c.db.create_proposal("acme/old", 600, "with_rule", "g", rule, DATA, tenant="acme")
    c.db.review(over, APPROVED, "ana", "", 100)
    c.db.db.execute("UPDATE proposals SET notified=1 WHERE id=?", (over,))
    assert c.db.expire_approved(200) == [over]  # the rule of a service removed since then runs out
    later = int(time.time()) + 3_600
    assert c.db.stuck(later) == 2
    assert c.notify_pending() == 0
    # the expired rule is still worth telling: somebody may have to take it out of a WAF
    assert (over, EXPIRED) in sent and waiting not in [x[0] for x in sent]
    assert c.db.stuck(later) == 0 and c.db.unnotified() == []
    # the alert was not notified and says so, instead of waiting until retention deletes it
    assert actions(c, waiting)[-1] == ("oaw", "not_notified") and c.db.proposal(waiting)["status"] == PENDING
    notices = c.db.unsent_notices()
    assert [n["message"]["code"] for n in notices] == ["notice_alerts_not_notified"]
    assert notices[0]["tenant"] == "acme" and notices[0]["message"]["params"]["ids"] == waiting
    assert c.notify_pending() == 0 and sent[-1][0] == "notice" and "acme/old is no longer configured" in sent[-1][1]
    assert c.notify_pending() == 0 and len(c.db.audit(waiting)) == 1  # once
    c.db.close()


def test_alerts_of_a_service_that_only_fails_wait(tmp_path: Path, monkeypatch: Any) -> None:
    c, sent = soc_core(tmp_path, monkeypatch)
    pid = c.db.create_proposal("acme/web", 600, "without_rule", "f", None, DATA, tenant="acme")
    c.db.db.execute("UPDATE services SET config='{}'")
    c.reload(soc_config(c.cfg, c.db), {})
    assert "acme/web" in c.cfg.errors and "acme/web" not in c.cfg.services
    assert c.notify_pending() == 0 and sent == [] and [p["id"] for p in c.db.unnotified()] == [pid]
    assert c.db.unsent_notices() == []
    c.db.close()


# --- a rule the database does not know is never deleted on sight ------------------


def test_restoring_a_backup_does_not_delete_live_rules(local: Any, tmp_path: Path) -> None:
    c, waf, _ = local()
    pid = proposes(c)
    c.approve(pid, "ana", "an attack", apply=True)
    assert f"oaw_{pid}" in waf.deployed_rules and c.reconcile() == 0
    # the backup is put back: the alert of that rule is not in it
    with c.db.transaction():
        c.db.db.execute("DELETE FROM proposals WHERE id=?", (pid,))
    assert c.reconcile() == 0 and c.reconcile() == 0
    assert f"oaw_{pid}" in waf.deployed_rules, "protection approved by a person is not removed by a restore"
    assert [(x["id"], x["zone"], x["waf"]) for x in c.unknown_rules()] == [(pid, ZONE_RE, "cloudflare")]
    notices = [n["message"] for n in c.db.unsent_notices()]
    assert [n["code"] for n in notices] == ["notice_rule_unknown"]  # told once, not on every cycle
    assert "oaw unknown-rules --remove" in notices[0]["message"] and notices[0]["params"]["id"] == pid
    entries = [x for x in c.db.admin_audit() if x["action"] == "rule_unknown"]
    assert len(entries) == 1 and entries[0]["object"] == f"rule:{pid}"

    with pytest.raises(NotFoundError):
        c.remove_unknown_rule("ffffffff", "ana")
    c.remove_unknown_rule(pid, "ana")
    assert waf.deployed_rules == {} and c.unknown_rules() == []
    removed = [x for x in c.db.admin_audit() if x["action"] == "rule_unknown_removed"]
    assert [(x["user"], x["object"]) for x in removed] == [("ana", f"rule:{pid}")]


def test_unknown_rule_removed_in_the_waf_is_forgotten_and_one_with_an_alert_is_not_touched(local: Any) -> None:
    c, waf, _ = local()
    own = f"OAW x [inst:{c.db.instance()}]"
    waf.apply_rule(ZONE_RE, "oaw_00000000", "x", "log", own)
    assert c.reconcile() == 0 and [x["id"] for x in c.unknown_rules()] == ["00000000"]
    waf.deployed_rules.clear()
    assert c.reconcile() == 0 and c.unknown_rules() == []
    # found without an alert, and by the time somebody removes it the alert is there: decide on the alert
    pid = proposes(c)
    c.approve(pid, "ana", "an attack", apply=True)
    c.db.set_setting(f"unknown_rule:{pid}", json.dumps({"waf": "cloudflare", "zone": ZONE_RE, "since": 1}))
    with pytest.raises(OAWError, match="has an alert"):
        c.remove_unknown_rule(pid, "ana")
    assert f"oaw_{pid}" in waf.deployed_rules


def test_unknown_rules_from_the_command_line(local: Any, tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    c, waf, _ = local()
    waf.apply_rule(ZONE_RE, "oaw_00000000", "x", "log", f"OAW x [inst:{c.db.instance()}]")
    assert c.reconcile() == 0
    toml = tmp_path / "c.toml"
    toml.write_text(
        f'database = "{tmp_path}/c.db"\n[cloudflare]\nsecret_env = "T"\nallow_apply = true\n'
        f'[services.web]\nwaf = "cloudflare"\nzone = "{ZONE_RE}"\nallow_apply = true\n'
        '[services.web.source]\ntype = "file"\npath = "no-existe"\n'
    )
    monkeypatch.setenv("T", "t")
    monkeypatch.setattr(Core, "applier", lambda self, name, secret_env="": waf)
    x = ["-c", str(toml), "unknown-rules"]
    assert main(x) == 0
    out = capsys.readouterr().out
    assert "00000000" in out and ZONE_RE in out and "--remove ID --person NAME --yes" in out
    assert main([*x, "--remove", "00000000"]) == 2  # nobody signs it
    assert main([*x, "--remove", "00000000", "--person", "ana"]) == 1 and "oaw_00000000" in waf.deployed_rules
    assert "repeat with --yes" in capsys.readouterr().err
    assert main([*x, "--remove", "00000000", "--person", "ana", "--yes"]) == 0 and waf.deployed_rules == {}
    assert main(x) == 0 and "found no rule" in capsys.readouterr().out
    assert main(["-c", str(toml), "health"]) == 1 and "WARNING" not in capsys.readouterr().out


# --- terms are enforced before anything else, and lateness is told -----------------


def test_expired_rule_is_withdrawn_before_reading_any_window(local: Any, monkeypatch: Any) -> None:
    c, waf, _ = local()
    pid = proposes(c)
    now = int(time.time())
    c.approve(pid, "ana", "an attack", apply=True)
    c.db.db.execute("UPDATE proposals SET expires=? WHERE id=?", (now - 2 * 86_400 - 3 * 3_600, pid))
    in_waf_while_watching: list[bool] = []
    monkeypatch.setattr(c, "_watch", lambda s, t: in_waf_while_watching.append(bool(waf.deployed_rules)))
    c.cycle(now, notify=False)
    assert in_waf_while_watching == [False], "a slow SIEM must not keep a rule past its term in the WAF"
    last = c.db.audit(pid)[-1]
    assert (last["action"], last["reason"]) == ("withdrawn", "removed from the WAF 2 d 3 h after its term was over")
    notices = [n["message"] for n in c.db.unsent_notices()]
    assert [n["code"] for n in notices] == ["notice_rule_withdrawn_late"]
    assert notices[0]["params"] == {"service": "web", "id": pid, "late": "2 d 3 h"}


def test_rule_withdrawn_on_time_raises_no_notice_and_a_down_waf_is_asked_once(local: Any, monkeypatch: Any) -> None:
    c, waf, _ = local()
    pid = proposes(c)
    now = int(time.time())
    c.approve(pid, "ana", "an attack", apply=True)
    c.db.db.execute("UPDATE proposals SET expires=? WHERE id=?", (now - LATE_WITHDRAWAL + 60, pid))
    waf.down, asked = True, list[str]()
    original = Waf.withdraw
    monkeypatch.setattr(Waf, "withdraw", lambda self, where: asked.append("x") or original(self, where))
    monkeypatch.setattr(c, "_watch", lambda s, t: None)
    assert c.cycle(now) >= 1 and len(asked) == 1  # once per pass, as before, although it is tried first
    waf.down = False
    c.cycle(now)
    assert waf.deployed_rules == {} and c.db.audit(pid)[-1]["reason"] == "removed from the WAF"
    assert c.db.unsent_notices() == []


def test_watcher_enforces_terms_before_loading_any_history(tmp_path: Path, monkeypatch: Any) -> None:
    configuration, db = soc_inventory(tmp_path, "")
    order: list[str] = []
    monkeypatch.setattr(Core, "enforce_terms", lambda self, now=None: order.append("terms") or set())
    monkeypatch.setattr(Core, "backfill", lambda self, s, days, now=None: order.append("history") or 0)
    monkeypatch.setattr(Core, "gap", lambda self, s, now: order.append("gap") or [])
    Watcher(configuration).pass_no(db)
    assert order[0] == "terms" and order.count("terms") == 1 and "history" in order
    db.close()


# --- failures reach the log, secrets do not ---------------------------------------


def test_log_detail_tells_a_full_disk_from_a_bug_without_repeating_messages() -> None:
    assert log_detail(sqlite3.OperationalError("database is locked")) == "OperationalError: database is locked"
    full = OSError(errno.ENOSPC, "No space left on device", "/private/path/with-a-token")
    assert log_detail(full) == "OSError: ENOSPC, No space left on device"
    assert log_detail(RuntimeError("https://hooks.example/secret-token")) == "RuntimeError"
    assert log_detail(ValueError("invalid url https://x/secret")) == "ValueError"
    assert log_detail(ExternalServiceError("https://x/secret answered 500", 500)) == "ExternalServiceError"


@pytest.mark.parametrize(
    ("error", "seen"),
    [
        (sqlite3.OperationalError("database is locked"), "OperationalError: database is locked"),
        (sqlite3.OperationalError("database or disk is full"), "database or disk is full"),
        (OSError(errno.ENOSPC, "x", "/secret/path"), "ENOSPC, No space left on device"),
    ],
)
def test_failure_before_the_api_is_logged_and_answered(
    soc: SetupSession, monkeypatch: Any, caplog: Any, error: Exception, seen: str
) -> None:
    def breaks(self: LiveConfig) -> Any:
        raise error

    monkeypatch.setattr(LiveConfig, "borrow", breaks)
    with caplog.at_level(logging.INFO):
        answer = soc.nav().get("/api/health?token=abc")
    assert answer == (500, {"error": "internal error", "code": "internal_error", "params": {}})
    failures = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(failures) == 1 and seen in failures[0].getMessage() and "GET /api/health" in failures[0].getMessage()
    assert "/secret/path" not in caplog.text and "abc" not in caplog.text


def test_database_failure_inside_the_api_and_the_cycle_is_named(
    soc: SetupSession, monkeypatch: Any, caplog: Any, local: Any
) -> None:
    def breaks(*_: Any, **__: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    ana = soc.nav("ana")
    monkeypatch.setattr(Store, "proposal_queue", breaks)
    with caplog.at_level(logging.ERROR):
        assert ana.get("/api/queue")[0] == 500
        c, _, _ = local()
        monkeypatch.setattr(c, "_watch", breaks)
        assert c.cycle() >= 1 and c.errors["web"] == "unexpected failure (OperationalError)"
    assert caplog.text.count("OperationalError: database is locked") == 2


def test_client_hanging_up_is_not_an_error(soc: SetupSession, monkeypatch: Any, caplog: Any) -> None:
    def hangs_up(self: LiveConfig) -> Any:
        raise BrokenPipeError

    monkeypatch.setattr(LiveConfig, "borrow", hangs_up)
    with caplog.at_level(logging.INFO), pytest.raises(OSError):  # whichever way the cut shows
        soc.nav().get("/api/health")
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


# --- work per request that does not grow -----------------------------------------


def test_tenants_builds_one_core_for_the_whole_answer(soc: SetupSession, monkeypatch: Any) -> None:
    db = soc.db()
    inv = Inventory(db)
    inv.add_connection("acme", "logs", "file", {"path": "x"})
    for name in ("a", "b", "c", "d"):
        inv.add_service("acme", name, {"connection": "logs", "waf": "aws"})
    db.close()
    admin, built, original = soc.nav("admin"), list[int](), api_module.Api._core

    def counting(self: Any, p: Any, **k: Any) -> Core:
        built.append(1)
        return original(self, p, **k)

    monkeypatch.setattr(api_module.Api, "_core", counting)
    status_code, r = admin.get("/api/tenants")
    assert status_code == 200 and len(r["tenants"][0]["services"]) == 4 and len(built) == 1


def plans(db: Store) -> dict[str, str]:
    queries = {
        "stuck": "SELECT count(*) FROM proposals WHERE notified=0 AND status NOT IN ('a','b','c')"
        " AND max(created, coalesce(expires, 0))<1",
        "unnotified": "SELECT * FROM proposals WHERE notified=0 AND coalesce(panel_until, 0)<1 ORDER BY created",
        "in_waf": "SELECT * FROM proposals WHERE applied IS NOT NULL",
        "to_withdraw": "SELECT count(*) FROM proposals WHERE applied IS NOT NULL AND status IN ('a','b')",
        "term": "SELECT id FROM proposals WHERE status='approved' AND expires<=1",
    }
    return {k: " | ".join(r[3] for r in db.db.execute("EXPLAIN QUERY PLAN " + q)) for k, q in queries.items()}


def test_polled_queries_read_an_index_not_the_table(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    found = plans(db)
    assert "proposals_unnotified" in found["stuck"] and "proposals_unnotified" in found["unnotified"]
    assert "TEMP B-TREE" not in found["unnotified"]
    assert "proposals_in_waf" in found["in_waf"] and "proposals_in_waf" in found["to_withdraw"]
    assert "proposals_term" in found["term"]
    a = db.create_proposal("web", 600, "with_rule", "f", Rule.of({"asn": 64500}), DATA)
    b = db.create_proposal("web", 600, "with_rule", "g", Rule.of({"asn": 64501}), DATA)
    db.review(a, APPROVED, "ana", "", 100)
    db.set_applied(a, {"zone": "z", "rule": "r"})
    assert db.expire_approved(200) == [a] and db.expire_approved(200) == []
    assert db.health_counts(int(time.time()) + 1) == (2, 1) and [p["id"] for p in db.to_withdraw()] == [a]
    stamp = db.activity_stamp()
    db.review(b, "rejected", "ana", "")
    assert db.activity_stamp() != stamp
    assert db.health_counts(int(time.time()) + 1) == (1, 1)
    db.close()


def test_database_already_on_this_schema_gets_the_new_indexes(tmp_path: Path) -> None:
    path = tmp_path / "s.db"
    db = Store(path)
    for name in store_module._LATE_INDEXES:
        db.db.execute(f"DROP INDEX {name}")
    assert "proposals_unnotified" not in plans(db)["stuck"] and db._version() == SCHEMA
    db.close()
    store_module._indexed.discard(str(path))  # as another process would find it: the release candidate made it
    db = Store(path)
    assert "proposals_unnotified" in plans(db)["stuck"] and db._version() == SCHEMA
    db.close()


def test_public_health_gives_no_figures_and_cannot_be_used_to_load_the_server(
    soc: SetupSession, monkeypatch: Any
) -> None:
    asked, original = list[int](), Store.health_counts

    def counting(self: Store, before_ts: int) -> tuple[int, int]:
        asked.append(1)
        return original(self, before_ts)

    monkeypatch.setattr(Store, "health_counts", counting)
    anonymous = soc.nav()
    for _ in range(5):
        assert anonymous.get("/api/health") == (503, {"ok": False, "watcher": False})
    assert len(asked) == 1
    status_code, r = soc.nav("admin").get("/api/health")
    assert status_code == 503 and len(asked) == 2  # with a session, fresh
    assert {"services", "stuck_notifications", "rules_pending_withdrawal", "unknown_rules", "pass_in_progress"} <= set(
        r
    )
    assert "unknown_rules" not in soc.nav("ana").get("/api/health")[1]
    # a bearer token, good or bad, is not looked at here: the public answer, never 401 or 429, and no figures
    stale = soc.nav().raw("GET", "/api/health", hdr={"Authorization": "Bearer oaw_" + "0" * 12 + "_" + "x" * 43})
    assert (stale[0], json.loads(stale[2])) == (503, {"ok": False, "watcher": False})
    monkeypatch.setattr(api_module, "HEALTH_TTL", 0.0)
    anonymous.get("/api/health")
    assert len(asked) == 4


def test_overview_is_reused_while_nothing_is_written(soc: SetupSession, monkeypatch: Any) -> None:
    computed, original = list[int](), Store.overview

    def counting(self: Store, tenants: Any) -> Any:
        computed.append(1)
        return original(self, tenants)

    monkeypatch.setattr(Store, "overview", counting)
    admin, ana = soc.nav("admin"), soc.nav("ana")
    first = admin.get("/api/overview")[1]
    assert admin.get("/api/overview")[1] == first and len(computed) == 1
    assert ana.get("/api/overview")[0] == 200 and len(computed) == 2  # what each one may see is its own answer
    db = soc.db()
    pid = db.create_proposal("acme/web", 600, "with_rule", "f", Rule.of({"asn": 64500}), DATA, tenant="acme")
    after = admin.get("/api/overview")[1]["tenants"][0]
    assert sum(after["pending"].values()) == 1 and len(computed) == 3  # a new alert shows at once
    db.review(pid, "rejected", "ana", "")
    db.close()
    assert sum(admin.get("/api/overview")[1]["tenants"][0]["pending"].values()) == 0  # and so does a decision
    monkeypatch.setattr(api_module, "OVERVIEW_TTL", 0.0)
    admin.get("/api/overview")
    assert len(computed) == 5


# --- refusals: one count per network, forgotten in time, a ceiling for strangers ---


def test_quota_folds_ipv6_forgets_and_has_a_ceiling(monkeypatch: Any, caplog: Any) -> None:
    clock = Clock()
    monkeypatch.setattr(time, "monotonic", clock)
    per_address = Quota(2, fold=api_module._source)
    assert per_address.take("2001:db8:1:2::1") and per_address.take("2001:db8:1:2:ffff::9")
    assert not per_address.take("2001:db8:1:2::3"), "a new address of the same /64 is the same visitor"
    assert per_address.take("2001:db8:1:3::1") and per_address.take("::ffff:192.0.2.1")
    assert per_address.take("192.0.2.1") and not per_address.take("192.0.2.1")
    assert len(per_address) == 3
    clock.t += 3_700
    assert per_address.take("198.51.100.7") and len(per_address) == 1  # the rest have been forgotten

    everybody = Quota(30, fold=api_module._source, overall=5)
    with caplog.at_level(logging.WARNING):
        taken = [everybody.take(f"2001:db8:{i:x}::1") for i in range(50)]
    assert sum(taken) == 5 and len(everybody) == 5  # neither audited nor remembered beyond the ceiling
    assert caplog.text.count("only the log") == 1
    clock.t += 3_700
    assert everybody.take("2001:db8:99::1")


def test_failed_logins_from_one_ipv6_network_are_audited_as_one_address(soc: SetupSession, monkeypatch: Any) -> None:
    api = soc.soc.api
    assert api.refusals.overall == api_module.ANONYMOUS_AUDIT_PER_HOUR and api.denials.overall == 0
    monkeypatch.setattr(api, "refusals", Quota(3, fold=api_module._source, overall=api_module.ANONYMOUS_AUDIT_PER_HOUR))
    db = soc.db()
    for i in range(6):
        p = api_module.ApiRequest(db, f"2001:db8:1:2::{i + 1:x}")
        p.body = {"user": f"u{i}", "password": "x" * 12}
        assert api.dispatch("POST", "/api/login", "", p).status_code in (401, 429)
    assert len([x for x in db.admin_audit() if x["action"] in ("login_failed", "login_delayed")]) == 3
    db.close()
