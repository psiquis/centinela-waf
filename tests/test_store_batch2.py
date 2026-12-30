"""Hourly aggregates, closing statuses, actors and migration from 0.3.1."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from centinela.errors import CentinelaError, NotFoundError
from centinela.model import Rule, Traffic
from centinela.store import (
    APPROVED,
    DAY,
    EXPIRED,
    HANDLED_ELSEWHERE,
    LEGITIMATE,
    PENDING,
    REJECTED,
    SCHEMA,
    Store,
)
from tests.test_migration import BASE_0_2, BASE_0_3_0

T0 = 1_800_000_000 // DAY * DAY

# what 0.3.1 (schema 5) added over 0.3.0
BASE_0_3_1 = BASE_0_3_0.replace(
    "PRAGMA user_version=4;",
    """
ALTER TABLE ventanas ADD COLUMN norma TEXT NOT NULL DEFAULT '';
ALTER TABLE sesiones ADD COLUMN ultima INTEGER NOT NULL DEFAULT 0;
ALTER TABLE fallos_aviso ADD COLUMN veces INTEGER NOT NULL DEFAULT 1;
ALTER TABLE propuestas ADD COLUMN recordada INTEGER;
ALTER TABLE propuestas ADD COLUMN recordatorios INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usuarios ADD COLUMN ultimo_fallo INTEGER NOT NULL DEFAULT 0;
CREATE TABLE ajustes (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
INSERT INTO ajustes VALUES ('inventario', 7);
INSERT INTO ajustes VALUES ('instancia', 'abcd1234');
CREATE TABLE intentos_ventana (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (servicio, inicio));
PRAGMA user_version=5;
""",
)


@pytest.mark.parametrize("sql", [BASE_0_2, BASE_0_3_0, BASE_0_3_1], ids=["0.2", "0.3.0", "0.3.1"])
def test_migration_from_older_schemas(tmp_path: Path, sql: str) -> None:
    db = sqlite3.connect(tmp_path / "v.db")
    db.executescript(sql)
    has_traffic = db.execute("SELECT coalesce(sum(n),0) FROM trafico").fetchone()[0]
    db.close()
    a, new_value = Store(tmp_path / "v.db"), Store(tmp_path / "n.db")

    def tables(x: Store) -> dict[str, set[str]]:
        names = [f[0] for f in x.db.execute("SELECT name FROM sqlite_master WHERE type IN ('table','index')")]
        return {n: {c["name"] for c in x.db.execute(f"PRAGMA table_info({n})")} for n in names}

    assert tables(a) == tables(new_value)
    assert SCHEMA == 7 and a.db.execute("PRAGMA user_version").fetchone()[0] == 7
    assert a.db.execute("SELECT coalesce(sum(n),0) FROM traffic_hourly").fetchone()[0] == has_traffic
    p = a.proposal("0000abcd")
    assert p["campaign"] == "" and p["status"] in (PENDING, APPROVED)
    if sql == BASE_0_3_1:
        assert a.instance() == "abcd1234"


def _reference(a: Store, service: str, start: int, days: int) -> dict[tuple[Any, ...], tuple[int, ...]]:
    """The baseline computed as in 0.3.1: grouping all the windows at once."""
    where = a._exclude_rules(service)
    q = (
        "SELECT ja4, asn, ua, method, path, sum(n), sum(e4xx), sum(probing), sum(static_hits),"  # noqa: S608
        " sum(CASE WHEN (? - start) % 86400 <= 3600 OR (? - start) % 86400 >= 82800 THEN n ELSE 0 END),"
        " sum(CASE WHEN (start / 86400) % 2 = 0 THEN n ELSE 0 END),"
        " sum(CASE WHEN (? / 86400 - start / 86400) % 7 = 0 THEN n ELSE 0 END)"
        f" FROM traffic WHERE service=? AND start>=? AND start<?{where} GROUP BY 1,2,3,4,5"
    )
    rows = a.db.execute(q, (start, start, start, service, start - days * DAY, start))
    return {tuple(f[:5]): tuple(f[5:]) for f in rows}


def _as_dict(t: Traffic) -> dict[tuple[Any, ...], tuple[int, ...]]:
    assert t.n_hour is not None and t.n_even is not None and t.n_weekday is not None
    extra = zip(t.n_hour.tolist(), t.n_even.tolist(), t.n_weekday.tolist(), strict=True)
    return {f[:5]: (*f[5:], *e) for f, e in zip(t.rows(), extra, strict=True)}


def _full(a: Store, days: int, step: int = 600) -> None:
    r = np.random.default_rng(3)
    with a.transaction():
        for start in range(T0 - days * DAY, T0 + DAY, step):
            rows = {
                (f"j{r.integers(3)}", 64500 + int(r.integers(4)), "|curl/|", "GET", f"/p{r.integers(3)}")
                for _ in range(5)
            }
            a.save_window("s", start, Traffic.from_rows([(*f, int(r.integers(1, 9)), 1, 0, 0) for f in rows]), "x")


def test_baseline_with_aggregates_is_identical(tmp_path: Path) -> None:
    a = Store(tmp_path / "a.db")
    _full(a, 16)
    # a rule that starts in the middle of an hour and another set aside from a full hour
    a.create_proposal("s", T0 - 2 * DAY + 1_800 + 600, "d", "f", Rule.of({"asn": 64501, "path": "/p1"}), {})
    a.create_proposal("s", T0 - 5 * DAY, "d", "g", Rule.of({"ua": "curl/", "asn": 64502}), {})
    for start in (T0, T0 + 600, T0 + 3_000, T0 + 3_600 * 13 + 1_200):
        for days in (1, 7, 15):
            assert _as_dict(a.baseline("s", start, days, 1)) == _reference(a, "s", start, days), (start, days)


def test_replace_and_purge_keep_aggregates(tmp_path: Path) -> None:
    a = Store(tmp_path / "a.db")
    _full(a, 2)
    a.replace_window("s", T0 - DAY, Traffic.from_rows([("z", 1, "", "GET", "", 1000, 0, 0, 0)]), "n")
    a.purge_service("s", T0 - DAY)
    tally = "SELECT coalesce(sum(n),0) FROM {} WHERE service='s' AND {}>=?"
    for since in (T0 - DAY, T0):
        hour = a.db.execute(tally.format("traffic_hourly", "hour"), (since,)).fetchone()[0]
        assert hour == a.db.execute(tally.format("traffic", "start"), (since,)).fetchone()[0]
    assert a.db.execute("SELECT min(hour) FROM traffic_hourly").fetchone()[0] == T0 - DAY


def test_closing_statuses(tmp_path: Path) -> None:
    a = Store(tmp_path / "a.db")
    rule = Rule.of({"asn": 64500})

    def new_value() -> str:
        return a.create_proposal("s", T0, "alert_with_rule", "f", rule, {})

    for status in (LEGITIMATE, HANDLED_ELSEWHERE, REJECTED):
        pid = new_value()
        a.review(pid, status, "ana", "")
        assert a.proposal(pid)["status"] == status
        with pytest.raises(CentinelaError, match="already"):
            a.review(pid, APPROVED, "ana", "")
    pid = new_value()
    a.review(pid, APPROVED, "ana", "", T0 + 10)
    a.review(pid, HANDLED_ELSEWHERE, "ana", "")
    a.db.execute("UPDATE proposals SET status=? WHERE id=?", (EXPIRED, pid))
    a.review(pid, LEGITIMATE, "ana", "")


def test_only_legitimate_traffic_returns_to_the_baseline(tmp_path: Path) -> None:
    a = Store(tmp_path / "a.db")
    row = Traffic.from_rows([("", 64500, "", "GET", "", 100, 0, 0, 0)])
    with a.transaction():
        a.save_window("s", T0, row, "alert_with_rule", volume=True)
    pid = a.create_proposal("s", T0, "alert_with_rule", "f", Rule.of({"asn": 64500}), {})
    assert a.baseline("s", T0 + 600, 1).total == 0
    a.review(pid, HANDLED_ELSEWHERE, "ana", "")
    assert a.baseline("s", T0 + 600, 1).total == 0 and not a.active_rules("s", T0 + 600)
    a.db.execute("UPDATE proposals SET status=? WHERE id=?", (PENDING, pid))
    a.review(pid, LEGITIMATE, "ana", "")
    assert a.baseline("s", T0 + 600, 1).total == 100
    assert a.db.execute("SELECT volume FROM windows").fetchone()[0] == 0


def test_actors_and_deployments(tmp_path: Path) -> None:
    a = Store(tmp_path / "a.db")
    fixed = a.add_actor("c/s", 64500, "", "partner", None, "ana")
    a.add_actor("c/s", 0, "bingbot", "search_engine", T0 + 100, "ana")
    assert len(a.actors("c/s", T0)) == 2 and len(a.actors("c/s", T0 + 200)) == 1
    with pytest.raises(NotFoundError):
        a.remove_actor("c/other", fixed)
    assert a.remove_actor("c/s", fixed)["note"] == "partner"
    a.open_deployment("c/s", T0, T0 + 3600, "ana", "v9")
    (d,) = a.deployments("c/s", T0 + 1)
    with pytest.raises(NotFoundError):
        a.close_deployment("c/other", d["id"], T0 + 1)
    a.close_deployment("c/s", d["id"], T0 + 1)
    assert not a.deployments("c/s", T0 + 1) and not a.in_deployment("c/s", T0 + 1, T0 + 2)


def test_previous_volume_counts_windows_without_traffic_on_the_path(tmp_path: Path) -> None:
    a = Store(tmp_path / "a.db")
    with a.transaction():
        for day in (1, 2):
            t = Traffic.from_rows([("", 1, "", "POST", "/login" if day == 1 else "", 50, 9, 0, 0)])
            a.save_window("s", T0 - day * DAY, t, "x")
        a.save_window("s", T0 - 3 * DAY, t, "x", volume=True)
        a.save_window("s", T0 - DAY + 7_200, t, "x")  # another hour
    totals_list, requests, failures = a.previous_volume("s", T0, 7, ["/login"])
    assert (
        sorted(totals_list) == [50, 50]
        and sorted(requests["/login"]) == [0, 50]
        and sorted(failures["/login"]) == [0, 9]
    )
