"""The cycle with several services at once, history by ranges and volume alerts."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from centinela import engine
from centinela.config import parse_config
from centinela.errors import SourceError
from centinela.notifications import compose
from centinela.service import Centinela
from centinela.sources import File

T = 1_800_000_000 // 86_400 * 86_400 + 43_200
JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"


def line(t: int, path: str = "/", status: int = 200, n: int = 1, **more: Any) -> dict[str, Any]:
    base = {"time": t, "ip": "1.1.1.1", "asn": 64500, "ja4": JA4, "ua": "Chrome/1", "method": "GET"}
    return {**base, "path": path, "status": status, "n": n, **more}


def set_up(tmp_path: Path, lines: list[dict[str, Any]], services: int = 1, **cfg: Any) -> Centinela:
    path = tmp_path / "t.jsonl"
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    web = {
        "waf": "cloudflare", "delay_minutes": 0, "paths": ["/login"], "sensitive_paths": ["/login"],
        "source": {"type": "file", "path": str(path)}, "min_baseline_days": 0,
    }  # fmt: skip
    names = [f"web{i}" for i in range(services)]
    return Centinela(
        parse_config({"database": str(tmp_path / "c.db"), "services": dict.fromkeys(names, web), **cfg}),
        {}, console=False,
    )  # fmt: skip


def history(days: int = 3, n: int = 100) -> list[dict[str, Any]]:
    """Six windows around the hour of T on each of the previous days."""
    return [line(T - d * 86_400 + k * 600, n=n) for d in range(days, 0, -1) for k in range(-3, 3)]


def test_volume_spike_alerts_without_rule(tmp_path: Path) -> None:
    c = set_up(tmp_path, [*history(), line(T, n=2_000, path="/a/0123456789abcdef0123"), line(T + 600, n=2_000)])
    s = c.cfg.services["web0"]
    c.backfill(s, 4, T)
    decision, pid = c.process(s, T)
    assert decision == engine.VOLUME_ALERT and pid
    p = c.db.proposal(pid)
    assert p["rule"] is None and p["data"]["volume"]["factor"] == 20 and "multiplied by 20" in p["data"]["reason"]
    ctx = p["data"]["context"]
    assert ctx["asns"][0] == {"asn": 64500, "requests": 2000, "name": "", "crawler": False}
    assert ctx["sample_paths"] == ["/a/…"] and ctx["ips"] == 1 and p["campaign"] == f"{JA4}|64500"
    title, _, status_code = compose(p, None)
    assert "Unusual volume" in title and not status_code
    assert c.process(s, T + 600) == (engine.VOLUME_ALERT, None)  # the same alert, seen again
    assert c.db.proposal(pid)["times"] == 2
    # those windows are not used as reference; once it is said to be legitimate, they are again
    assert c.db.db.execute("SELECT count(*) FROM windows WHERE volume=1").fetchone()[0] == 2
    c.resolve(pid, "legitimate", "ana", "campaign")
    assert c.db.db.execute("SELECT count(*) FROM windows WHERE volume=1").fetchone()[0] == 0


def test_failures_on_a_sensitive_path_count_separately(tmp_path: Path) -> None:
    login = [line(x["time"], "/login", 200, 40) for x in history()]
    c = set_up(tmp_path, [*history(n=2_000), *login, line(T, n=2_000), line(T, "/login", 401, 600)])
    s = c.cfg.services["web0"]
    c.backfill(s, 4, T)
    _, pid = c.process(s, T)
    spike = c.db.proposal(pid or "")["data"]["volume"]
    assert spike["path"] == "/login" and c.db.proposal(pid or "")["priority"] == 1


def test_known_actor_does_not_count_towards_volume(tmp_path: Path) -> None:
    c = set_up(tmp_path, [*history(), line(T, n=100), line(T, n=5_000, asn=64600)])
    s = c.cfg.services["web0"]
    c.backfill(s, 4, T)
    c.db.add_actor("web0", 64600, "", "partner", None, "ana")
    assert c.process(s, T)[0] != engine.VOLUME_ALERT


def test_several_services_in_parallel_and_one_unresponsive(tmp_path: Path, monkeypatch: Any) -> None:
    c = set_up(tmp_path, [line(T - 600)], services=4, service_timeout_seconds=10)
    release_it, read_count = threading.Event(), []
    original = File.read

    def read(self: File, since: int, until: int) -> Iterator[dict[str, Any]]:
        thread = threading.current_thread().name
        read_count.append(thread)
        if len(read_count) == 1:
            release_it.wait(60)  # this service hangs
        yield from original(self, since, until)

    monkeypatch.setattr(File, "read", read)
    object.__setattr__(c.cfg, "service_timeout_seconds", 1)
    c.workers = 2
    before = time.monotonic()
    assert c.cycle(T) == 1
    assert time.monotonic() - before < 20
    assert all(h.startswith("centinela") for h in read_count) and len(read_count) == 4
    assert [bool(c.db.last_window(f"web{i}")) for i in range(4)].count(True) == 3
    # still stuck: it is not launched again, and the others carry on
    c._wait.clear()
    assert c.cycle(T + 600) == 1 and len(read_count) == 7
    release_it.set()
    c.shutdown_workers()


def test_history_by_ranges_and_fallback_to_windows(tmp_path: Path, monkeypatch: Any) -> None:
    lines = [line(T - 86_400 + k * 600, "/login", 503 if k % 2 else 200, 10) for k in range(144)]
    lines += [line(T - 600, n=5, waf_action="block")]
    c = set_up(tmp_path, lines)
    s = c.cfg.services["web0"]
    readings: list[int] = []
    original = File.read_range

    def tally(self: File, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        readings.append(until - since)
        yield from original(self, since, until, step)

    monkeypatch.setattr(File, "read_range", tally)
    assert c.backfill(s, 1, T) == 144
    assert readings == [6 * 3600] * 4
    assert c.db.origin("web0", T - 86_400, T) == (1440, 720, 5)
    by_ranges = [tuple(f) for f in c.db.db.execute("SELECT * FROM traffic ORDER BY 1,2,3,4,5,6,7")]

    def failing(self: File, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        if step:
            raise SourceError("the query does not accept ranges")
        yield from original(self, since, until, step)

    another = tmp_path / "b"
    another.mkdir()
    d = set_up(another, lines)
    monkeypatch.setattr(File, "read_range", failing)
    assert d.backfill(d.cfg.services["web0"], 1, T) == 144
    assert [tuple(f) for f in d.db.db.execute("SELECT * FROM traffic ORDER BY 1,2,3,4,5,6,7")] == by_ranges


def test_failing_origin_is_reported_but_does_not_alert(tmp_path: Path) -> None:
    c = set_up(tmp_path, [*[line(T - 7_200 + k * 600, n=200) for k in range(6)], line(T - 600, status=503, n=300)])
    s = c.cfg.services["web0"]
    c.backfill(s, 1, T)
    assert not c.origin_down(s, T - 3_600) and "100%" in c.origin_down(s, T)


def test_missing_fields(tmp_path: Path) -> None:
    c = set_up(tmp_path, [{"time": T, "verb": "GET", "path": "/", "status": 200}])
    s = c.cfg.services["web0"]
    try:
        c.read_window(s, T)
    except Exception as e:
        assert 'method (looked for in "method", missing in 100%)' in str(e)
    else:
        raise AssertionError("it had to fail")
