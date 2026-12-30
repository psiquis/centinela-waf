"""Performance figures of the approach of 0.4.0 against that of 0.3.1, reproducible.

    .venv/bin/python tools/benchmark.py

It measures three things with synthetic data (fixed seed) and simulated sources with a fixed wait:

1. The baseline: grouping all the windows at once (0.3.1) against adding up the hourly aggregates.
2. Loading the history: one query per window (0.3.1) against six-hour chunks.
3. One pass with several slow services: one after another (0.3.1) against four at once.

It takes less than 200 MB of disk in a temporary folder and one or two minutes. The figures depend on the
machine: they serve to compare the two approaches, not as a promise of performance.
"""

from __future__ import annotations

import json
import logging
import os
import statistics
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import numpy as np

from centinela.config import parse_config
from centinela.model import Traffic
from centinela.service import Centinela
from centinela.sources import File
from centinela.store import Store

HOUR, DAY = 3_600, 86_400
T = 1_800_000_000 // DAY * DAY + DAY // 2
DAYS, COMBINATIONS, ROWS = 28, 1_500, 200
WINDOW_WAIT, SERVICE_WAIT, SERVICES = 0.05, 1.0, 8


def timed(f: Callable[[], object], times: int = 1) -> float:
    timings = []
    for _ in range(times):
        before = time.perf_counter()
        f()
        timings.append(time.perf_counter() - before)
    return statistics.median(timings)


def baseline(folder: Path) -> None:
    r = np.random.default_rng(1)
    combos = [
        (f"j{i % 40}", 64500 + i % 25, f"|Chrome/{i % 30}|", "GET" if i % 5 else "POST", f"/p{i % 97}")
        for i in range(COMBINATIONS)
    ]
    weights = 1 / np.arange(1, COMBINATIONS + 1)  # a few very frequent combinations and a long tail
    weights /= weights.sum()
    db = Store(folder / "base.db")
    with db.transaction():
        for start in range(T - DAYS * DAY, T, 600):
            chosen = np.unique(r.choice(COMBINATIONS, ROWS, p=weights))
            rows = [(*combos[i], int(r.integers(1, 20)), 0, 0, 0) for i in chosen.tolist()]
            db.save_window("s", start, Traffic.from_rows(rows), "x")

    def before() -> None:
        q = (
            "SELECT ja4, asn, ua, method, path, sum(n), sum(e4xx), sum(probing), sum(static_hits),"
            " sum(CASE WHEN (? - start) % 86400 <= 3600 OR (? - start) % 86400 >= 82800 THEN n ELSE 0 END),"
            " sum(CASE WHEN (start / 86400) % 2 = 0 THEN n ELSE 0 END),"
            " sum(CASE WHEN (? / 86400 - start / 86400) % 7 = 0 THEN n ELSE 0 END)"
            " FROM traffic WHERE service=? AND start>=? AND start<? GROUP BY 1,2,3,4,5"
        )
        rows = db.db.execute(q, (T, T, T, "s", T - DAYS * DAY, T)).fetchall()
        Traffic.from_rows([tuple(f)[:9] for f in rows])

    detail = db.db.execute("SELECT count(*) FROM traffic").fetchone()[0]
    hours = db.db.execute("SELECT count(*) FROM traffic_hourly").fetchone()[0]
    a, b = timed(before, 5), timed(lambda: db.baseline("s", T, DAYS), 5)
    db.close()
    mb = (folder / "base.db").stat().st_size / 1e6
    print(f"baseline, {DAYS} days: {detail} detail rows, {hours} hourly, {mb:.0f} MB with both tables")
    print(f"  0.3.1 {a:.2f} s -> 0.4.0 {b:.2f} s (median of 5)")


def with_wait(seconds: float, requests: list[int]) -> None:
    """Every query to the source takes ``seconds``, like a real SIEM."""
    original = File.__dict__["_original"]

    def read_range(self: File, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        requests.append(1)
        time.sleep(seconds)
        yield from original(self, since, until, step)

    File.read_range = read_range  # type: ignore[method-assign]


def build(folder: Path, name: str, services: int) -> Centinela:
    path = folder / "t.jsonl"
    if not path.exists():
        with path.open("w") as f:
            for t in range(T - 3 * DAY, T + 600, 600):
                for i in range(10):
                    f.write(json.dumps({
                        "time": t, "ip": f"10.0.0.{i}", "asn": 64500, "ja4": "j", "ua": "Chrome/1",
                        "method": "GET", "path": f"/p{i}", "status": 200, "n": 5,
                    }) + "\n")  # fmt: skip
    web = {
        "waf": "cloudflare", "delay_minutes": 0, "min_baseline_days": 0, "baseline_days": 3,
        "source": {"type": "file", "path": str(path)},
    }  # fmt: skip
    cfg = {"database": str(folder / f"{name}.db"), "services": {f"web{i}": web for i in range(services)}}
    return Centinela(parse_config(cfg), {}, console=False)


def history_data(folder: Path) -> None:
    for version, ranges in (("0.3.1", False), ("0.4.0", True)):
        requests: list[int] = []
        with_wait(WINDOW_WAIT, requests)
        File.by_ranges = ranges
        c = build(folder, f"history-{ranges}", 1)
        before = time.perf_counter()
        loaded = c.backfill(c.cfg.services["web0"], 3, T)
        takes = time.perf_counter() - before
        c.db.close()
        print(f"  {version}: {loaded} windows, {len(requests)} queries, {takes:.1f} s")


def pass_no(folder: Path) -> None:
    for version, thread_list in (("0.3.1", 1), ("0.4.0", 4)):
        c = build(folder, f"pass-{thread_list}", SERVICES)
        with_wait(0, [])
        for s in c.cfg.services.values():
            c.backfill(s, 3, T)
        with_wait(SERVICE_WAIT, [])
        c.workers = thread_list
        before = time.perf_counter()
        c.cycle(T + 600)
        takes = time.perf_counter() - before
        c.shutdown_workers()
        done_items = sum(c.db.last_window(n) == T for n in c.cfg.services)
        c.db.close()
        print(f"  {version}: {done_items} of {SERVICES} services up to date in {takes:.1f} s")


def main() -> None:
    logging.disable(logging.WARNING)  # the test data carries no valid JA4 fingerprint and would warn endlessly
    File._original = File.read_range  # type: ignore[attr-defined]
    print(f"{os.cpu_count()} CPU")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        baseline(folder)
        print(f"loading 3 days of history, source that takes {WINDOW_WAIT * 1000:.0f} ms per query:")
        history_data(folder)
        print(f"one pass, {SERVICES} services whose source takes {SERVICE_WAIT:.0f} s:")
        pass_no(folder)


if __name__ == "__main__":
    main()
