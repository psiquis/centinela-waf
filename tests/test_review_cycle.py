"""The cycle in the face of failures: attacks that return, unreadable windows, lost answers and unsent notifications."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from oaw.config import load, parse_config
from oaw.errors import ExternalServiceError, OAWError, SourceError
from oaw.inventory import Inventory
from oaw.model import Normalizer, Rule, WindowBuilder
from oaw.panel import Panel
from oaw.service import NOT_ANALYZED, WINDOW_ATTEMPTS, Core
from oaw.store import APPROVED, DAY, EXPIRED, REJECTED, UNREADABLE, Store
from oaw.watcher import MAX_LOAD_FAILURES, LiveConfig, Watcher

ZONE_RE = "a" * 32
T = 1_800_000_000 // 600 * 600


class Source:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.error: Exception | None = None

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        if self.error:
            raise self.error
        yield from self.records


class Waf:
    """A pretend Cloudflare zone, which may lose answers or refuse."""

    def __init__(self) -> None:
        self.deployed_rules: dict[str, dict[str, str]] = {}
        self.lose_response = False
        self.reject = 0
        self.down = False

    def apply_rule(self, zone: str, ref: str, expression: str, action: str, description: str) -> dict[str, str]:
        if self.reject:
            raise ExternalServiceError("no", self.reject)
        self.deployed_rules[ref] = {
            "ref": ref,
            "description": description,
            "zone": zone,
            "rule_set": "c",
            "rule": "r" + ref,
        }
        if self.lose_response:
            raise ExternalServiceError("the connection was cut")
        return {"zone": zone, "rule_set": "c", "rule": "r" + ref}

    def rules(self, zone: str) -> list[dict[str, str]]:
        if self.down:
            raise ExternalServiceError("down", 500)
        return [dict(r) for r in self.deployed_rules.values() if r["zone"] == zone]

    def withdraw(self, where: Any) -> None:
        if self.down:
            raise ExternalServiceError("down", 500)
        self.deployed_rules = {k: v for k, v in self.deployed_rules.items() if v["rule"] != where["rule"]}


def record(n: int = 1, **more: Any) -> dict[str, Any]:
    row = {"ip": "1.1.1.1", "asn": 64500, "ja4": "", "ua": "Chrome/1", "method": "GET", "path": "/x", "status": 200}
    return {**row, "n": n, **more}


def configure(tmp_path: Path, **service: Any) -> Any:
    web = {
        "waf": "cloudflare", "zone": ZONE_RE, "paths": ["/x", "/login"], "allow_apply": True,
        "source": {"type": "file", "path": "no-existe"}, **service,
    }  # fmt: skip
    return parse_config({
        "database": str(tmp_path / "c.db"), "cloudflare": {"secret_env": "T", "allow_apply": True, "description_names": True},
        "services": {"web": web},
    })  # fmt: skip


@pytest.fixture
def set_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    open_items: list[Core] = []

    def apply_change(**service: Any) -> tuple[Core, Waf, Source]:
        c = Core(configure(tmp_path, **service), {"T": "t"}, console=False)
        waf, source = Waf(), Source()
        monkeypatch.setattr(c, "applier", lambda name, secret_env="": waf)
        monkeypatch.setattr(c, "source", lambda s: source)
        open_items.append(c)
        return c, waf, source

    yield apply_change
    for c in open_items:
        c.db.close()


def proposes(c: Core, window: int = T, signature: str = "f") -> str:
    return c.db.create_proposal("web", window, "alert_with_rule", signature, Rule.of({"asn": 64666}), DATA)


DATA: dict[str, Any] = {"shifts": [], "signals": {}, "measurements": {}, "coverage": 1.0, "collateral_upper": 0.0}


def actions(c: Core, pid: str) -> list[tuple[str, str]]:
    return [(x["person"], x["action"]) for x in c.db.audit(pid)]


# --- C1: an expired rule does not silence the attack that returns ----------------


def test_expired_rule_neither_sets_traffic_aside_nor_silences_alerts(set_up: Any) -> None:
    c, _, _ = set_up()
    pid = proposes(c)
    c.db.review(pid, APPROVED, "ana", "", T + 3_600)
    assert [p["id"] for p in c.db.active_rules("web", T + 600)] == [pid]
    assert c.db.duplicate("web", "f", 0, T + 600) == pid
    # expired, even though the cycle that marks it has not run yet
    assert c.db.active_rules("web", T + 7_200) == [] and c.db.duplicate("web", "f", 0, T + 7_200) is None
    c.db.expire_approved(T + 7_200)
    assert c.db.active_rules("web", T + 600) == [] and c.db.duplicate("web", "f", 0, T + 600) is None


def test_ongoing_pending_alert_is_reminded(set_up: Any) -> None:
    c, _, _ = set_up()
    pid = proposes(c)
    c.db.mark_delivered(pid, "x")
    c.db.mark_notified(pid)
    assert not c.db.remind(pid, T + 3_600, 4 * 3_600)
    assert c.db.remind(pid, T + 4 * 3_600, 4 * 3_600)
    assert [p["id"] for p in c.db.unnotified()] == [pid] and c.db.delivered(pid) == set()
    assert not c.db.remind(pid, T + 5 * 3_600, 4 * 3_600)


# --- C10: a window there is no way to read ---------------------------------------


def test_unreadable_window_is_skipped_and_reported(set_up: Any) -> None:
    c, _, source = set_up(max_events=1_000)
    s = c.cfg.services["web"]
    source.records = [record()] * 1_001
    for _ in range(WINDOW_ATTEMPTS - 1):
        assert c.cycle(T + 900) == 1 and c.db.last_window(s.name) is None
    assert c.cycle(T + 900) == 0
    assert c.db.last_decisions(s.name, 1)[0][2] == UNREADABLE
    (p,) = c.db.proposals()
    assert p["decision"] == NOT_ANALYZED and p["priority"] == 1 and p["rule"] is None
    assert "possible volumetric attack" in p["data"]["reason"]
    assert c.db.analyzed(s.name, 0, T + DAY) == 0


def test_source_down_does_not_skip_windows(set_up: Any) -> None:
    c, _, source = set_up()
    source.error = SourceError("no connection")
    for _ in range(WINDOW_ATTEMPTS + 2):
        c._wait.clear()
        assert c.cycle(T + 900) == 1
    assert c.db.last_window("web") is None and not c.db.proposals()


def test_failing_service_is_retried_with_backoff(set_up: Any, monkeypatch: Any) -> None:
    c, _, source = set_up()
    source.error = SourceError("no connection")
    calls: list[int] = []
    original = c.pending
    monkeypatch.setattr(c, "pending", lambda s, t: calls.append(t) or original(s, t))
    for _ in range(4):
        assert c.cycle(T + 900) == 1  # even if it does not try, it still counts as down
    assert len(calls) == 2 and "web" in c.errors


# --- C12 and C7: the end of the cycle --------------------------------------------


def test_failure_at_cycle_end_does_not_prevent_the_rest(set_up: Any, monkeypatch: Any) -> None:
    c, _, _ = set_up()
    done_count: list[str] = []

    def breaks() -> int:
        raise RuntimeError("secret-that-stays-in")

    monkeypatch.setattr(c, "withdraw_expired", breaks)
    monkeypatch.setattr(c, "notify_pending", breaks)
    monkeypatch.setattr(c.db, "purge", lambda t: done_count.append("purge"))
    assert c.cycle(T + 900) == 2 and done_count == ["purge"]


def test_each_service_keeps_its_own_history(tmp_path: Path, set_up: Any) -> None:
    c, _, source = set_up(baseline_days=3)
    empty_one = WindowBuilder(c._norm["web"]).traffic()
    with c.db.transaction():
        for service in ("web", "deactivated"):
            for days in (2, 10):
                c.db.save_window(service, T - days * DAY, empty_one, "history")
    source.records = [record()]
    c.cycle(T)
    assert c.db.first_window("web") == T - 2 * DAY
    assert c.db.first_window("deactivated") == T - 10 * DAY


def test_gap_is_filled_after_a_long_stop(set_up: Any) -> None:
    c, _, source = set_up(baseline_days=3)
    s = c.cfg.services["web"]
    with c.db.transaction():
        c.db.save_window("web", T - 3 * DAY, WindowBuilder(c._norm["web"]).traffic(), "history")
    source.records = [record()]
    now = T + 900
    gap = c.gap(s, now)
    assert gap and gap[0] == T - 3 * DAY + 600 and gap[-1] < c.pending(s, now)[0]
    assert c.fill_gap(s, now) == len(gap) and c.gap(s, now) == [] and not c.db.proposals()


# --- C2: changing how the traffic is grouped -------------------------------------


def test_history_grouped_differently_is_not_used(set_up: Any) -> None:
    c, _, source = set_up()
    s = c.cfg.services["web"]
    empty_one = WindowBuilder(c._norm["web"]).traffic()
    with c.db.transaction():
        c.db.save_window("web", T - 600, empty_one, "history", "r:other|u:other")
    assert c._ignored(s, T) == ["path", "ua"] and c.stale_history(s, T) == 1
    source.records = [record()]
    assert c.reload_history(s, now=T) == (1, 0)
    assert c._ignored(s, T) == [] and c.stale_history(s, T) == 0


# --- points 3 to 6: creating and removing rules ----------------------------------


def test_records_who_creates_it(set_up: Any) -> None:
    c, waf, _ = set_up()
    pid = proposes(c)
    c.approve(pid, "admin", "public", apply=True)
    assert actions(c, pid) == [("admin", "approved"), ("admin", "applying"), ("admin", "applied")]
    description = waf.deployed_rules[f"oaw_{pid}"]["description"]
    assert "approved by admin, applied by admin" in description and c.db.instance() in description


def test_lost_response_leaves_no_orphan_rule(set_up: Any) -> None:
    c, waf, _ = set_up()
    pid = proposes(c)
    waf.lose_response = True
    with pytest.raises(ExternalServiceError):
        c.approve(pid, "ana", "", apply=True)
    assert waf.deployed_rules and c.db.proposal(pid)["applied"]["pending"]
    assert c.reconcile() == 0
    assert not c.db.proposal(pid)["applied"].get("pending") and actions(c, pid)[-1] == ("ana", "applied")


def test_lost_response_then_rejected_is_removed(set_up: Any) -> None:
    c, waf, _ = set_up()
    pid = proposes(c)
    waf.lose_response = True
    with pytest.raises(ExternalServiceError):
        c.approve(pid, "ana", "", apply=True)
    c.db.review(pid, REJECTED, "luis", "it was a customer")
    waf.down = True
    assert c.withdraw_expired() == 1 and c.db.proposal(pid)["applied"]["error"]
    assert c.reconcile() == 1
    waf.down = False
    assert c.withdraw_expired() == 0 and waf.deployed_rules == {} and c.db.proposal(pid)["applied"] is None
    assert actions(c, pid)[-1] == ("luis", "withdrawn")


def test_flat_refusal_leaves_no_intent_and_a_lost_one_is_forgotten(set_up: Any, monkeypatch: Any) -> None:
    c, waf, _ = set_up()
    pid = proposes(c)
    waf.reject = 403
    with pytest.raises(ExternalServiceError):
        c.approve(pid, "ana", "", apply=True)
    assert c.db.proposal(pid)["applied"] is None and actions(c, pid)[-1] == ("ana", "not_applied")
    waf.reject = 502
    with pytest.raises(ExternalServiceError):
        c.approve(pid, "ana", "", apply=True)
    assert c.reconcile() == 0 and c.db.proposal(pid)["applied"]["pending"]  # it may still show up
    after = time.time() + 301
    monkeypatch.setattr(time, "time", lambda: after)
    assert c.reconcile() == 0 and c.db.proposal(pid)["applied"] is None


def test_waf_rules_nobody_backs(set_up: Any) -> None:
    c, waf, _ = set_up()
    own = f"OAW x [inst:{c.db.instance()}]"
    waf.apply_rule(ZONE_RE, "oaw_00000000", "x", "log", own)
    waf.apply_rule(ZONE_RE, "oaw_11111111", "x", "log", "from another installation [inst:ffffffff]")
    waf.apply_rule(ZONE_RE, "manual", "x", "log", "x")
    pid = proposes(c)
    c.db.review(pid, APPROVED, "ana", "", T)
    c.db.expire_approved(T + 1)
    waf.apply_rule(ZONE_RE, f"oaw_{pid}", "x", "log", own)
    assert c.reconcile() == 0 and c.db.proposal(pid)["status"] == EXPIRED
    # the one whose alert is over is withdrawn. The one with our mark and no alert may be what a restored backup
    # does not know of: it is reported, never deleted on sight (tests/test_operability.py)
    assert sorted(waf.deployed_rules) == ["manual", "oaw_00000000", "oaw_11111111"]
    assert [x["id"] for x in c.unknown_rules()] == ["00000000"]


def test_without_service_permission_the_waf_is_not_touched(set_up: Any) -> None:
    c, waf, _ = set_up(allow_apply=False)
    pid = proposes(c)
    assert not c.can_apply("web")
    with pytest.raises(OAWError, match="does not create rules for this service"):
        c.approve(pid, "ana", "", apply=True)
    assert waf.deployed_rules == {} and c.db.proposal(pid)["status"] == "pending"


@pytest.mark.parametrize("action", ["managed_challenge", "block"])
def test_visitor_visible_actions_need_permission_and_two_people(set_up: Any, action: str) -> None:
    permissions = {"allow_block": True} if action == "block" else {}
    c, waf, _ = set_up(waf_options={"action": action}, **permissions)
    pid = proposes(c)
    with pytest.raises(OAWError, match="does not allow that"):
        c.approve(pid, "ana", "", apply=True)
    c, waf, _ = set_up(waf_options={"action": action}, allow_visitor_impact=True, **permissions)
    with pytest.raises(OAWError, match="dual approval"):
        c.approve(pid, "ana", "", apply=True)
    c.approve(pid, "ana", "")
    with pytest.raises(OAWError, match="another person"):
        c.approve(pid, "ana", "", apply=True)
    assert waf.deployed_rules == {}
    c.approve(pid, "luis", "", apply=True)
    assert (
        len(waf.deployed_rules) == 1
        and "approved by ana, applied by luis" in waf.deployed_rules[f"oaw_{pid}"]["description"]
    )


# --- C13: a channel that is down -------------------------------------------------


def test_down_channel_is_tried_once_per_pass_with_backoff(set_up: Any, monkeypatch: Any) -> None:
    c, _, _ = set_up()
    attempts: list[str] = []

    class Down:
        def send(self, p: Any, rule: Any) -> None:
            attempts.append(p["id"])
            raise OAWError("no contesta")

    monkeypatch.setattr(c, "_channels_for", lambda tenant: [("global:webhook:X", Down())])
    for i in range(3):
        proposes(c, T, str(i))
    assert c.notify_pending() == 3 and len(attempts) == 1
    assert c.notify_pending() == 3 and len(attempts) == 2  # the first failure is retried right away
    assert c.notify_pending() == 3 and len(attempts) == 2  # after that it waits
    assert c.db.stuck(int(time.time()) + 1) == 3


def test_schema_5_stores_the_installation_id(tmp_path: Path) -> None:
    a, b = Store(tmp_path / "a.db"), Store(tmp_path / "b.db")
    assert a.instance() != b.instance() and len(a.instance()) == 8
    a.close()
    b.close()


# --- C11, C13, C17 and C25: the watcher and its connections ----------------------


def soc(tmp_path: Path, server_url: str) -> tuple[LiveConfig, Store]:
    path = tmp_path / "c.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\nnetwork = {{ allowed = ["127.0.0.1"] }}\n')
    configuration = LiveConfig(path, load(path))
    db = configuration.open_one()
    inv = Inventory(db)
    inv.add_tenant("acme", "ACME")
    inv.add_connection("acme", "logs", "file", {"path": str(tmp_path / "missing.jsonl")})
    inv.add_service("acme", "web", {"connection": "logs", "waf": "aws"})
    return configuration, db


def test_history_load_retries_without_limit(tmp_path: Path) -> None:
    configuration, db = soc(tmp_path, "")
    watcher = Watcher(configuration)
    waits = []
    for i in range(1, 7):
        watcher.pass_no(db)
        times, not_before = watcher._failures["acme/web"]
        assert times == i
        waits.append(not_before - time.monotonic())
        assert ("acme/web" in watcher.loading) == (
            i < MAX_LOAD_FAILURES
        )  # after that it watches with whatever there is
        watcher.pass_no(db)  # it does not insist during the wait
        assert watcher._failures["acme/web"][0] == i
        watcher._failures["acme/web"] = times, 0
    assert waits == sorted(waits) and "history" in watcher.errors["acme/web"]
    db.close()


def test_watcher_fills_the_gap_at_startup_and_says_so(tmp_path: Path) -> None:
    configuration, db = soc(tmp_path, "")
    now = int(time.time())
    records = tmp_path / "missing.jsonl"
    records.write_text("")
    with db.transaction():
        db.save_window("acme/web", now // 600 * 600 - 2 * DAY, WindowBuilder(Normalizer((), ())).traffic(), "history")
    watcher = Watcher(configuration)
    watcher.pass_no(db)
    assert "stop" in watcher.notes["acme/web"]
    assert len(db.processed("acme/web", now - 3 * DAY, now)) >= 144  # the one there was and a one-day gap
    db.close()


def test_inventory_is_reread_only_on_change_and_connections_are_reused(tmp_path: Path) -> None:
    configuration, db = soc(tmp_path, "")
    first = configuration.read(db)
    assert configuration.read(db) is first
    Inventory(db).update_tenant("acme", name="Other")
    assert configuration.read(db) is not first
    with configuration.borrow() as a:
        pass
    with configuration.borrow() as b:
        assert a is b
    configuration.close()
    db.close()


# --- C18: saving in the panel while it loads -------------------------------------


def test_saving_while_loading_does_not_leave_two_jobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    alive_items: list[threading.Event] = []

    def job(self: Panel, halt: threading.Event) -> None:
        alive_items.append(halt)
        halt.wait(30)

    monkeypatch.setattr(Panel, "_loop", job)
    panel = Panel(tmp_path / "missing.toml")
    panel.start_up()
    first_one = panel._thread
    panel.start_up()
    assert first_one and not first_one.is_alive() and alive_items[0].is_set() and not alive_items[1].is_set()
    panel._stop.set()


def test_history_load_can_be_interrupted(set_up: Any) -> None:
    c, _, source = set_up()
    source.records = [record()]
    rounds = iter([False, False, True])
    c.should_stop = lambda: next(rounds)
    assert c.backfill(c.cfg.services["web"], 1, T) == 2


# --- point 9: time limit per service ---------------------------------------------


class Clock:
    """Every reading of the monotonic clock advances ``step`` seconds."""

    def __init__(self, step: float) -> None:
        self.t, self.step = 0.0, step

    def __call__(self) -> float:
        self.t += self.step
        return self.t


def test_window_that_never_finishes_is_cut(set_up: Any, monkeypatch: Any) -> None:
    c, _, source = set_up()
    source.records = [record()] * 2_000
    monkeypatch.setattr(time, "monotonic", Clock(c.cfg.service_timeout_seconds + 1))
    with pytest.raises(SourceError, match="takes longer than"):
        c.read_window(c.cfg.services["web"], T)


def test_service_stays_within_its_time_budget(set_up: Any, monkeypatch: Any) -> None:
    c, _, _ = set_up()
    done_count: list[int] = []
    monkeypatch.setattr(c, "pending", lambda s, t: [T - 1200, T - 600, T])
    monkeypatch.setattr(c, "process", lambda s, start: done_count.append(start) or ("no_alert", None))
    monkeypatch.setattr(time, "monotonic", Clock(c.cfg.service_timeout_seconds * 0.6))
    c._watch(c.cfg.services["web"], T + 900)
    assert done_count == [T - 1200]
