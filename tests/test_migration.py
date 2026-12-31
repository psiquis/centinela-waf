"""Databases of earlier schemas, simultaneous openings and retention."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from oaw.config import parse_config
from oaw.errors import OAWError
from oaw.model import Rule
from oaw.store import SCHEMA, Store

DAY = 86_400


def test_database_from_0_6_0(tmp_path: Path) -> None:
    dump = Path(__file__).parent / "data" / "base_0_6_0.sql"
    db = sqlite3.connect(tmp_path / "v.db")
    db.executescript(dump.read_text())
    db.close()
    a, new = Store(tmp_path / "v.db"), Store(tmp_path / "n.db")

    def shape(x: Store) -> dict[tuple[str, str], set[str]]:
        found = x.db.execute("SELECT type, name FROM sqlite_master").fetchall()
        return {
            (f["type"], f["name"]): {c["name"] for c in x.db.execute(f"PRAGMA table_info({f['name']})")} for f in found
        }

    assert shape(a) == shape(new)
    assert a.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA == 8
    assert a.instance() == "3bee5a01" and len(a.proposals()) == 3
    a.close()
    new.close()


@pytest.mark.parametrize("version", [1, 6, SCHEMA + 1])
def test_a_database_that_cannot_be_upgraded_is_refused(tmp_path: Path, version: int) -> None:
    path = tmp_path / "v.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE something (x)")
    db.execute(f"PRAGMA user_version={version}")
    db.close()
    with pytest.raises(OAWError, match=f"another version .schema {version}"):
        Store(path)
    db = sqlite3.connect(path)
    assert [f[0] for f in db.execute("SELECT name FROM sqlite_master")] == ["something"]  # left as it was
    db.close()


def test_opening_a_new_database_concurrently(tmp_path: Path) -> None:
    failures: list[Exception] = []
    for i in range(40):
        path, output = tmp_path / f"{i}.db", threading.Barrier(6)

        def open_one(path: Path = path, output: threading.Barrier = output) -> None:
            output.wait()
            try:
                Store(path).close()
            except sqlite3.Error as e:
                failures.append(e)

        thread_list = [threading.Thread(target=open_one) for _ in range(6)]
        for h in thread_list:
            h.start()
        for h in thread_list:
            h.join()
    assert not failures


def test_retention(tmp_path: Path) -> None:
    a = Store(tmp_path / "r.db")
    now = 2_000_000_000
    cutoff = now - 400 * DAY
    rule = Rule.of({"asn": 64500})

    def proposal(created: int) -> str:
        pid = a.create_proposal("web", created, "with_rule", "f", rule, {})
        a.db.execute("UPDATE proposals SET created=?, last_seen=? WHERE id=?", (created, created, pid))
        return pid

    old, recent, with_note, deployed_rule = (proposal(t) for t in (cutoff - 10, cutoff + 10, cutoff - 10, cutoff - 10))
    a.db.execute("UPDATE proposals SET applied='{}' WHERE id=?", (deployed_rule,))
    for pid in (old, recent):
        a.db.execute(
            "INSERT INTO audit (proposal,date,person,action,reason) VALUES (?,?,'ana','x','')", (pid, cutoff - 5)
        )
        a.mark_delivered(pid, "channel")
    a.db.execute("INSERT INTO notes (proposal,date,user,text) VALUES (?,?,'ana','x')", (with_note, cutoff + 5))
    for date in (cutoff - 1, cutoff + 1):
        a.db.execute("INSERT INTO admin_audit (date,user,action,object,detail) VALUES (?,'a','b','c','')", (date,))
    a.db.execute("INSERT INTO sessions VALUES ('h','ana',0,?,0)", (now - 1,))

    a.purge_old(cutoff, now)
    assert {p["id"] for p in a.proposals()} == {recent, with_note, deployed_rule}
    assert not a.audit(old) and not a.delivered(old)
    assert a.audit(recent) and a.delivered(recent) == {"channel"}
    assert [x["date"] for x in a.admin_audit() if x["action"] != "log_trimmed"] == [cutoff + 1]
    assert a.verify_audit() == []
    assert a.db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0


def test_retention_in_configuration() -> None:
    assert parse_config({"mode": "soc"}).retention_days == 400
    assert parse_config({"mode": "soc", "retention_days": 30}).retention_days == 30
