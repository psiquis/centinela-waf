"""What happens to an alert after it was told: the outbox, who asks for which event, and the delivery identifier."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from oaw.cli import _load_at_once
from oaw.config import parse_config
from oaw.errors import ConfigError
from oaw.messages import msg
from oaw.model import Rule
from oaw.notifications import DEFAULT_EVENTS, EVENTS, LIFECYCLE_EVENTS, check_channel, delivery_id, subscription
from oaw.service import Core
from oaw.simulator import window
from oaw.store import OUTBOX_TTL, SCHEMA, Store
from tests.conftest import END, Server
from tests.test_service import conf, write
from tests.test_webhook_contract import SCHEMA as WEBHOOK_SCHEMA_FILE
from tests.test_webhook_contract import problems

DATA_DIR = Path(__file__).parent / "data"
ADDED = ("delivery", "how", "by")  # what 0.11 adds to the body of an alert
# the body of an alert as 0.10.0 wrote it, key by key and in this order
BODY_0_10 = [
    "schema", "event", "id", "tenant", "service", "status", "decision", "priority", "window_start", "expires", "title",
    "detail", "neutral_rule", "waf", "action", "rule", "data", "brief", "panel", "deploy_to", "link",
]  # fmt: skip
DATA = {
    "measurements": {"requests": 900, "clients": 3},
    "coverage": 0.9,
    "collateral": 0.0,
    "signals": {},
    "shifts": [],
}


class Boom(Exception):
    pass


def events_of(db: Store) -> list[tuple[str, str, dict[str, Any]]]:
    rows = db.db.execute("SELECT event, channel, data FROM outbox ORDER BY id").fetchall()
    return [(f["event"], f["channel"], json.loads(f["data"])) for f in rows]


def waiting_of(db: Store) -> list[dict[str, Any]]:
    """What each channel is still owed."""
    q = (
        "SELECT channel, count(*) AS n, max(attempts) AS attempts, max(last_error) AS last_error FROM outbox"
        " WHERE channel<>'' GROUP BY channel"
    )
    return [dict(f) for f in db.db.execute(q)]


def new_alert(db: Store, **more: Any) -> str:
    return db.create_proposal("shop", END, "alert_with_rule", "sig", Rule.of({"asn": 64500}), dict(DATA), **more)


# --- the store: an event is written with its cause, or not at all ---------------------------------------------------


def test_each_change_writes_its_event(tmp_path: Path) -> None:
    db = Store(tmp_path / "c.db")
    a, b, c, d = (new_alert(db) for _ in range(4))
    until = int(time.time()) + 3600
    db.review(a, "approved", "ana", "seen", until)
    db.mark_applied(a, {"id": "r1", "zone": "z", "waf": "cloudflare"}, "ana")
    db.mark_applied(a, None, "oaw")
    db.review(b, "approved", "ana", "seen", until)
    db.mark_applied(b, {"manual": True, "since": 1, "person": "ana"}, "ana")
    db.mark_applied(b, None, "ana")
    db.review(a, "handled_elsewhere", "ana", "blocked at the edge")
    db.review(c, "legitimate", "ana", msg("history_known_actor", note="our monitoring"))
    db.review(d, "rejected", "ana", "no")
    assert [(e, x) for e, _, x in events_of(db)] == [
        ("alert.approved", {"status": "approved", "expires": until}),
        ("rule.applied", {"status": "approved", "expires": until, "by": "oaw"}),
        ("rule.withdrawn", {"status": "approved", "expires": until, "by": "oaw"}),
        ("alert.approved", {"status": "approved", "expires": until}),
        ("rule.applied", {"status": "approved", "expires": until, "by": "person"}),
        ("rule.withdrawn", {"status": "approved", "expires": until, "by": "person"}),
        ("alert.closed", {"status": "handled_elsewhere", "how": "handled_elsewhere"}),
        ("alert.closed", {"status": "legitimate", "how": "known_actor"}),
        ("alert.closed", {"status": "rejected", "how": "rejected"}),
    ]
    assert {e for e, _, _ in events_of(db)} <= set(LIFECYCLE_EVENTS)
    # nothing that is only bookkeeping tells anything: an attempt, its failure, a note, an assignment
    before = len(events_of(db))
    e = new_alert(db)
    db.set_applied(e, {"pending": True})
    db.set_applied(e, None)
    db.note_event(e, "oaw", "not_applied", "refused")
    db.add_note(e, "ana", "a note")
    db.assign(e, "ana", "ana")
    assert len(events_of(db)) == before


@pytest.mark.parametrize("change", ["approve", "close", "apply", "withdraw", "review"])
def test_an_event_and_its_cause_are_one_transaction(tmp_path: Path, monkeypatch: Any, change: str) -> None:
    """The process dies between the change and its event, in either order: neither is left without the other."""
    db = Store(tmp_path / "c.db")
    pid = new_alert(db, panel={"state": "running", "deadline": 1})
    db.mark_notified(pid)
    if change in ("apply", "withdraw"):
        db.review(pid, "approved", "ana", "seen", int(time.time()) + 3600)
    if change == "withdraw":
        db.mark_applied(pid, {"manual": True}, "ana")
    db.db.execute("DELETE FROM outbox")

    def act() -> None:
        if change == "approve":
            db.review(pid, "approved", "ana", "seen", int(time.time()) + 3600)
        elif change == "close":
            db.review(pid, "legitimate", "ana", "it was us")
        elif change == "apply":
            db.mark_applied(pid, {"manual": True}, "ana")
        elif change == "withdraw":
            db.mark_applied(pid, None, "ana")
        else:
            db.save_review(pid, {"headline": "x"}, {"state": "done", "verdict": "attack"}, 1, "the panel ended")

    def state() -> tuple[Any, ...]:
        p = db.proposal(pid)
        return p["status"], p["expires"], p["applied"], p["panel"], len(db.audit(pid)), events_of(db)

    start, real = state(), Store.add_event

    def dies_before(self: Store, *a: Any, **k: Any) -> None:
        raise Boom

    def dies_after(self: Store, *a: Any, **k: Any) -> None:
        real(self, *a, **k)
        raise Boom

    for dies in (dies_before, dies_after):
        monkeypatch.setattr(Store, "add_event", dies)
        with pytest.raises(Boom):
            act()
        assert state() == start and not db.db.in_transaction
    # and the other way round: the event is inside the transaction of whoever decides, and goes with it
    monkeypatch.setattr(Store, "add_event", real)
    with pytest.raises(Boom), db.transaction():
        act()
        assert len(events_of(db)) == 1
        raise Boom
    assert state() == start
    # a second connection, as after the process is started again, sees none of it either
    other = Store(tmp_path / "c.db")
    assert events_of(other) == [] and other.proposal(pid)["status"] == start[0]
    act()
    assert len(events_of(db)) == 1 and events_of(other) == events_of(db)


def test_reviewed_only_tells_what_went_out_without_its_panel(tmp_path: Path) -> None:
    db = Store(tmp_path / "c.db")
    done = {"state": "done", "verdict": "attack", "derivation": []}
    waiting = new_alert(db, panel={"state": "running", "deadline": int(time.time()) + 600})
    assert db.unnotified() == []  # the alert waits for its panel
    db.save_review(waiting, {}, done, 1, "ended in time")
    assert events_of(db) == [] and [p["id"] for p in db.unnotified()] == [waiting]  # "alert.created" carries it

    late = new_alert(db, panel={"state": "running", "deadline": int(time.time()) - 1})
    assert late in [p["id"] for p in db.unnotified()]  # its time is over: it goes out without the panel
    db.mark_delivered(late, "global:webhook:U")  # one channel has it, another is still failing
    db.save_review(late, {}, done, 1, "ended late")
    assert events_of(db) == [("alert.reviewed", "", {"status": "pending"})]

    interrupted, closed = (new_alert(db, panel={"state": "running", "deadline": 1}) for _ in range(2))
    db.mark_notified(interrupted)
    db.save_review(interrupted, {}, {"state": "interrupted"}, 2)  # nothing was concluded: nothing to tell
    db.mark_notified(closed)
    db.review(closed, "rejected", "ana", "no")
    db.db.execute("DELETE FROM outbox WHERE event='alert.closed'")
    db.save_review(closed, {}, done, 1, "ended after a person closed it")
    assert [e for e, _, _ in events_of(db)] == ["alert.reviewed"]


# --- migrations -----------------------------------------------------------------------------------------------------


def _old(tmp_path: Path, version: int) -> Path:
    """A database as each earlier schema left it. 10 is 11 without the tokens: nothing else changed between them."""
    path = tmp_path / f"v{version}.db"
    db = sqlite3.connect(path)
    db.executescript((DATA_DIR / f"base_schema_{9 if version == 9 else 11}.sql").read_text())
    if version == 10:
        db.executescript("DROP INDEX api_tokens_user; DROP TABLE api_tokens; PRAGMA user_version=10;")
    assert db.execute("PRAGMA user_version").fetchone()[0] == version
    assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='outbox'").fetchone()
    db.close()
    return path


@pytest.mark.parametrize("version", [9, 10, 11])
def test_migration_to_schema_12(tmp_path: Path, version: int) -> None:
    path = _old(tmp_path, version)
    raw = sqlite3.connect(path)
    kept = {
        t: raw.execute(f"SELECT * FROM {t} ORDER BY 1, 2").fetchall()  # noqa: S608 - fixed names
        for t in ("deliveries", "notification_failures", "tenants", "notices", "audit")
    }
    flags = raw.execute("SELECT id, status, notified, reminders, applied FROM proposals ORDER BY id").fetchall()
    raw.close()
    db, new = Store(path), Store(tmp_path / "new.db")
    assert db.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA == 13
    q = "SELECT type, name FROM sqlite_master ORDER BY type, name"
    assert [tuple(f) for f in db.db.execute(q)] == [tuple(f) for f in new.db.execute(q)]
    columns = "SELECT name, type, \"notnull\", dflt_value FROM pragma_table_info('outbox')"
    assert [tuple(f) for f in db.db.execute(columns)] == [tuple(f) for f in new.db.execute(columns)]
    # it starts empty: nothing that happened before the upgrade is told after it
    assert events_of(db) == [] and waiting_of(db) == []
    for table, rows in kept.items():
        now = db.db.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall()  # noqa: S608
        assert [tuple(f) for f in now] == rows, table
    q = "SELECT id, status, notified, reminders, applied FROM proposals ORDER BY id"
    assert [tuple(f) for f in db.db.execute(q)] == flags and db.verify_audit() == []
    if version >= 10:
        # what each channel had received, and what it was still owed, is as it was
        channels = json.loads(kept["tenants"][0][5])
        assert all("events" not in a and subscription(a) == frozenset(DEFAULT_EVENTS) for a in channels)
        (waiting,) = db.unnotified()
        assert db.delivered(waiting["id"]) == {"tenant:slack:OAW_SECRET_ACME_NOTIFICATION_SLACK_URL"}
        assert db.backing_off("acme", "tenant:webhook:OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_URL", 0) is False
    # and the upgraded database works: a decision writes its event
    pid = db.proposals()[0]["id"] if version >= 10 else new_alert(db)
    db.review(pid, "rejected", "ana", "no")
    assert [e for e, _, _ in events_of(db)] == ["alert.closed"]
    db.close()
    assert Store(path).db.execute("PRAGMA user_version").fetchone()[0] == 13  # opened again: nothing to do


def test_a_database_from_the_future_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "c.db"
    Store(path).close()
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version=14")
    raw.close()
    with pytest.raises(Exception, match="schema 14"):
        Store(path)


# --- delivery: a real receiver ---------------------------------------------------------------------------------------

EVERYTHING = [e for e in EVENTS if e != "notice"]


@pytest.fixture
def world(tmp_path: Path, history_data: Any) -> Any:
    """An alert in a local installation with two webhooks on one receiver: /old does not choose, /all asks for all."""
    servers: list[Server] = []

    def build(channels: list[dict[str, Any]] | None = None, **env: str) -> tuple[Core, Server, str]:
        server, attack = Server(), window("scanner", 40)
        servers.append(server)
        write(tmp_path, (END, attack), base=history_data)
        notifications = channels or [
            {"type": "webhook", "url_env": "OLD"},
            {"type": "webhook", "url_env": "ALL", "events": EVERYTHING},
        ]
        c = Core(
            parse_config(conf(tmp_path, notifications=notifications)),
            {"OLD": server.url + "/old", "ALL": server.url + "/all", **env},
        )
        s = c.cfg.services["shop"]
        _load_at_once(c, s, END)
        write(tmp_path, (END, attack))
        _, pid = c.process(s, END)
        assert pid
        return c, server, pid

    yield build
    for s in servers:
        s.http.shutdown()
        s.http.server_close()


def _got(server: Server, path: str) -> list[dict[str, Any]]:
    return [p["json"] for p in server.requests if p["path"] == path]


def test_the_life_of_an_alert_reaches_who_asked_for_it(world: Any) -> None:
    c, server, pid = world()
    assert c.notify_pending() == 0
    c.approve(pid, "zebedee", "seen in the SIEM")
    c._mark_manually(pid, True, "zebedee", "")
    assert c.notify_pending() == 0
    c.resolve(pid, "mark_withdrawn", "zebedee")
    c.resolve(pid, "handled_elsewhere", "zebedee", "blocked at the edge")
    assert c.notify_pending() == 0 and c.notify_pending() == 0  # and nothing is sent twice
    everything = _got(server, "/all")
    assert [b["event"] for b in everything] == [
        "alert.created", "alert.approved", "rule.applied", "rule.withdrawn", "alert.closed",
    ]  # fmt: skip
    # a channel that does not choose gets what it got before there was a choice
    assert [b["event"] for b in _got(server, "/old")] == ["alert.created"]
    created, approved, applied, withdrawn, closed = everything
    assert all(problems(b, WEBHOOK_SCHEMA_FILE) == [] for b in everything)
    assert all(set(b) == set(created) and b["id"] == pid for b in everything)
    assert (created["how"], created["by"]) == (None, None) == (approved["how"], approved["by"])
    assert approved["status"] == "approved" and isinstance(approved["expires"], int) and approved["rule"]
    assert applied["rule"] == approved["rule"] == created["rule"]
    assert (applied["by"], applied["status"], applied["how"]) == ("person", "approved", None)
    assert (withdrawn["by"], withdrawn["rule"], withdrawn["waf"]) == ("person", None, None)
    assert (closed["how"], closed["status"], closed["by"], closed["rule"]) == (
        "handled_elsewhere", "handled_elsewhere", None, None,
    )  # fmt: skip
    for b in everything[1:]:
        assert b["title"].startswith("[shop] ") and pid in b["title"] and b["detail"] and b["neutral_rule"]
        assert "zebedee" not in json.dumps(b)  # who decided stays in the console
    assert waiting_of(c.db) == [] and events_of(c.db) == []


def test_defaults_send_what_0_10_sent(world: Any, tmp_path: Path) -> None:
    """Saying nothing and asking for the default set are the same thing, byte for byte, and both are the body of
    0.10.0 with three keys added and nothing moved."""
    c, server, pid = world([
        {"type": "webhook", "url_env": "OLD"},
        {"type": "webhook", "url_env": "ALL", "events": list(DEFAULT_EVENTS)},
    ])  # fmt: skip
    assert c.notify_pending() == 0
    assert c.db.remind(pid, END + 5 * 3600, 4 * 3600) and c.notify_pending() == 0
    c.approve(pid, "ana", "seen")
    c._mark_manually(pid, True, "ana", "")
    assert c.db.expire_approved(int(time.time()) + 2 * 86_400) == [pid] and c.notify_pending() == 0
    assert c.db.remind_withdrawals(int(time.time()) + 4 * 86_400) == [pid] and c.notify_pending() == 0
    c.db.add_notice("", {"code": "", "params": {}, "message": "shop fails"})
    assert c.notify_pending() == 0
    old = [p for p in server.requests if p["path"] == "/old"]
    explicit = [p for p in server.requests if p["path"] == "/all"]
    events = ["alert.created", "alert.reminder", "rule.expired", "rule.withdrawal_due", "notice"]
    assert [p["json"]["event"] for p in old] == events == [p["json"]["event"] for p in explicit]
    for a, b in zip(old, explicit, strict=True):
        ja, jb = a["json"], b["json"]
        assert ja.pop("delivery") != jb.pop("delivery")  # one per channel
        assert json.dumps(ja, ensure_ascii=False) == json.dumps(jb, ensure_ascii=False)
    for p in old[:-1]:
        body = json.loads(p["body"])
        assert [k for k in body if k not in ADDED] == BODY_0_10 and (body["how"], body["by"]) == (None, None)
        # what 0.10.0 wrote is what is written now once the additions are taken out
        as_before = json.dumps({k: body[k] for k in BODY_0_10}, ensure_ascii=False)
        assert json.dumps({k: v for k, v in body.items() if k not in ADDED}, ensure_ascii=False) == as_before
    assert [k for k in json.loads(old[-1]["body"]) if k != "delivery"] == ["schema", "event", "type", "title", "detail"]
    # none of the events of afterwards was even kept for these channels
    assert events_of(c.db) == []


def test_the_delivery_id_survives_retries_and_tells_channels_apart(world: Any) -> None:
    c, server, pid = world()
    answers = iter([500, 200, 200, 500, 500])
    server.responds = lambda p: (next(answers, 200), {})
    assert c.notify_pending() == 1  # /old fails: only it is owed the alert
    assert c.notify_pending() == 0
    first, again = (p for p in server.requests if p["path"] == "/old")
    (other,) = (p for p in server.requests if p["path"] == "/all")
    for p in (first, again, other):
        assert p["headers"]["X-Oaw-Delivery"] == p["json"]["delivery"] and re.fullmatch(
            "[0-9a-f]{32}", p["json"]["delivery"]
        )
    assert first["json"]["delivery"] == again["json"]["delivery"] != other["json"]["delivery"]
    assert first["json"] == again["json"]
    # the same for an event of the outbox: two failures, then delivered, one identifier
    c.approve(pid, "ana", "seen")
    uid = c.db.db.execute("SELECT uid FROM outbox").fetchone()[0]
    server.requests.clear()
    assert c.notify_pending() == 1 and c.notify_pending() == 1
    (waiting,) = waiting_of(c.db)
    assert (waiting["n"], waiting["attempts"], waiting["channel"]) == (1, 2, "global:webhook:ALL")
    assert "500" in json.loads(waiting["last_error"])["message"]
    assert c.notify_pending() == 1 and len(server.requests) == 2  # backing off: not even tried
    c.db.forget_backoffs()
    assert c.notify_pending() == 0
    ids = [p["json"]["delivery"] for p in server.requests]
    assert len(ids) == 3 and len(set(ids)) == 1 and ids[0] not in (first["json"]["delivery"], other["json"]["delivery"])
    assert {p["json"]["event"] for p in server.requests} == {"alert.approved"}
    # it is this installation, the event and the channel, and nothing else
    assert ids[0] == delivery_id(c.db.instance(), "event", uid, "global:webhook:ALL")


def test_a_failing_channel_holds_only_its_own_events(world: Any) -> None:
    c, server, pid = world([
        {"type": "webhook", "url_env": "OLD", "events": EVERYTHING},
        {"type": "webhook", "url_env": "ALL", "events": EVERYTHING},
    ])  # fmt: skip
    assert c.notify_pending() == 0
    server.responds = lambda p: (503 if p["path"] == "/old" else 200, {})
    c.approve(pid, "ana", "seen")
    c._mark_manually(pid, True, "ana", "")
    assert c.notify_pending() == 2  # two events owed to the channel that fails
    assert [b["event"] for b in _got(server, "/all")] == ["alert.created", "alert.approved", "rule.applied"]
    assert len(_got(server, "/old")) == 2  # the alert, and one attempt: a channel that is down is tried once a pass
    assert [(x["channel"], x["n"]) for x in waiting_of(c.db)] == [("global:webhook:OLD", 2)]
    assert [f["channel"] for f in c.db.notification_failures("local")] == ["global:webhook:OLD"]
    server.responds = lambda p: (200, {})
    assert c.notify_pending() == 0
    # it gets what it missed in the order it happened, and the other channel nothing twice
    assert [b["event"] for b in _got(server, "/old")][2:] == ["alert.approved", "rule.applied"]
    assert len(_got(server, "/all")) == 3 and c.db.notification_failures("local") == []


def test_old_events_are_dropped_with_a_notice_never_in_silence(world: Any, caplog: Any) -> None:
    c, server, pid = world()
    assert c.notify_pending() == 0
    server.responds = lambda p: (500, {})
    c.approve(pid, "ana", "seen")
    assert c.notify_pending() == 1
    c.db.db.execute("UPDATE outbox SET created=?", (int(time.time()) - OUTBOX_TTL - 60,))
    assert c.db.stuck(int(time.time()) - 900) == 1  # the health counted it while it waited
    server.responds = lambda p: (200, {})
    c.db.forget_backoffs()
    assert c.notify_pending() == 0
    assert events_of(c.db) == [] and c.db.stuck(int(time.time()) - 900) == 0
    assert [b["event"] for b in _got(server, "/all")] == ["alert.created", "alert.approved"]  # the try that failed
    assert c.notify_pending() == 0  # the notice goes out on the next pass
    notices = [b for b in _got(server, "/old") if b["event"] == "notice"]  # /old takes the notices of the server
    assert (
        len(notices) == 1
        and "1 events could not be delivered to a webhook channel in 7 days" in notices[0]["detail"][0]
    )
    assert "dropped undelivered" in caplog.text


def test_events_nobody_asks_for_do_not_pile_up(world: Any) -> None:
    c, server, pid = world([{"type": "webhook", "url_env": "OLD"}])
    assert c.notify_pending() == 0
    c.approve(pid, "ana", "seen")
    assert [e for e, _, _ in events_of(c.db)] == ["alert.approved"]
    assert c.notify_pending() == 0 and events_of(c.db) == [] and len(server.requests) == 1
    # a channel that stops asking, or is gone, is owed nothing
    c2 = Core(parse_config({**_cfg_of(c), "notifications": [{"type": "webhook", "url_env": "ALL", "events": EVERYTHING}]}),
              {"ALL": server.url + "/all"}, store=c.db)  # fmt: skip
    c2._mark_manually(pid, True, "ana", "")
    server.responds = lambda p: (500, {})
    assert c2.notify_pending() >= 1 and len(events_of(c.db)) == 1
    assert c.notify_pending() == 0 and events_of(c.db) == []  # read again with the channel gone


def _cfg_of(c: Core) -> dict[str, Any]:
    d = Path(c.cfg.database).parent
    return conf(d)


def test_an_event_of_an_alert_that_was_erased_is_let_go(world: Any) -> None:
    c, server, pid = world()
    assert c.notify_pending() == 0
    c.approve(pid, "ana", "seen")
    c.db.db.execute("DELETE FROM proposals WHERE id=?", (pid,))
    assert c.notify_pending() == 0 and events_of(c.db) == [] and len(_got(server, "/all")) == 1


def test_every_kind_of_channel_can_tell_every_event(world: Any, capsys: Any) -> None:
    """Teams, Slack and the console get the same events in their own format, in the language of the client."""
    from oaw.notifications import ConsoleChannel, Remote, compose

    c, _, pid = world()
    c.approve(pid, "ana", "seen")
    p = c._message(c.db.proposal(pid))
    for event, more, said in (
        ("alert.approved", {}, "In force until"), ("alert.reviewed", {}, ""),
        ("alert.closed", {"how": "known_actor"}, "known actor"), ("alert.closed", {"how": "legitimate"}, "legitimate"),
        ("alert.closed", {"how": "rejected"}, "rejected"), ("rule.applied", {"by": "oaw"}, "OAW created"),
        ("rule.applied", {"by": "person"}, "by hand"), ("rule.withdrawn", {"by": "oaw"}, "OAW removed"),
        ("rule.withdrawn", {"by": "person"}, "A person marked"),
    ):  # fmt: skip
        told = {**p, "event": event, "event_data": more}
        title, lines, rule_text = compose(told, None)
        assert title.startswith("[shop] ") and pid in title and rule_text == "" and said in " ".join(lines)
        spanish = compose({**told, "language": "es"}, None)
        assert spanish[0] != title and len(spanish[1]) == len(lines)
        for kind in ("teams", "slack"):
            body = Remote({"type": kind, "url_env": "U"}, {"U": "https://hooks.example/x"})._body(told, None)
            assert title in json.dumps(body, ensure_ascii=False) and "alert.approved" not in json.dumps(body)
        ConsoleChannel().send(told, None)
        assert title in capsys.readouterr().out


# --- the configuration ----------------------------------------------------------------------------------------------


def test_subscription_in_the_configuration_file(tmp_path: Path) -> None:
    def parse(**channel: Any) -> Any:
        return parse_config(conf(tmp_path, notifications=[{"type": "webhook", "url_env": "U", **channel}]))

    assert subscription(parse().notifications[0]) == frozenset(DEFAULT_EVENTS)
    assert subscription(parse(events=["alert.closed"]).notifications[0]) == {"alert.closed"}
    for bad in ([], ["alert.created", "alert.created"], ["alert.unknown"], "alert.created", [1], None):
        with pytest.raises(ConfigError):
            parse(events=bad)
    with pytest.raises(ConfigError):
        parse(evnts=["alert.created"])
    # a file that 0.10 accepted still loads: the same channel twice, and keys the console never used
    assert len(parse_config(conf(tmp_path, notifications=[{"type": "webhook", "url_env": "U"}] * 2)).notifications) == 2
    parse_config(conf(tmp_path, notifications=[{"type": "console", "url_env": "U", "allow_http": True}]))
    twice = [{"type": "webhook", "url_env": "U"}, {"type": "webhook", "url_env": "U", "events": ["alert.closed"]}]
    with pytest.raises(ConfigError, match="different events"):
        parse_config(conf(tmp_path, notifications=twice))
    assert check_channel({"type": "console", "events": ["notice"]})["events"] == ["notice"]


def test_a_channel_can_decline_the_notices_of_the_server(world: Any) -> None:
    c, server, _ = world([
        {"type": "webhook", "url_env": "OLD", "events": ["alert.created"]},
        {"type": "webhook", "url_env": "ALL", "events": ["notice"]},
    ])  # fmt: skip
    c.db.add_notice("", {"code": "", "params": {}, "message": "shop fails"})
    assert c.notify_pending() == 0
    assert [b["event"] for b in _got(server, "/old")] == ["alert.created"]
    assert [b["event"] for b in _got(server, "/all")] == ["notice"]
    assert c.db.unnotified() == [] and c.db.unsent_notices() == []


def test_a_channel_with_thousands_waiting_does_not_hide_the_others(tmp_path: Path) -> None:
    db = Store(tmp_path / "c.db")
    q = "INSERT INTO outbox (uid,created,tenant,proposal,event,data,channel) VALUES (?,?,?,?,?,?,?)"
    for i in range(1500):
        db.db.execute(q, (f"u{i}", 1, "a", "p", "alert.approved", "{}", "a:webhook:DOWN"))
    db.db.execute(q, ("last", 1, "b", "p", "alert.approved", "{}", "b:webhook:UP"))
    due = db.due_events(10)
    assert [e["uid"] for e in due if e["tenant"] == "b"] == ["last"]
    assert [e["uid"] for e in due if e["tenant"] == "a"] == [f"u{i}" for i in range(100)]


def test_events_that_are_not_strings_are_refused() -> None:
    with pytest.raises(ConfigError):
        check_channel({"type": "webhook", "url_env": "HOOK", "events": [{}]})


def test_a_channel_written_twice_in_the_file_is_one_channel(tmp_path: Path) -> None:
    hook = {"type": "webhook", "url_env": "HOOK"}
    cfg = parse_config(conf(tmp_path, notifications=[hook, dict(hook)]))
    assert len(cfg.notifications) == 1
