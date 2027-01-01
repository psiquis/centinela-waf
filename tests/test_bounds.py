"""What the collateral bound is computed on: observed requests, days kept apart and traffic never seen."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pytest

from oaw import engine
from oaw.brief import brief_of, stored_data
from oaw.clients.cloudflare import Analytics, _NoSampleInterval, _observed
from oaw.config import THRESHOLD_LIMITS
from oaw.engine import Thresholds, wilson_upper
from oaw.model import Normalizer, Traffic, WindowBuilder
from oaw.store import Store

NEW = "t13d9999h2_999999999999_999999999999"
DAY = 86_400


def history(rows: list[tuple[str, int, int, int]], *, interval: float = 1.0) -> Traffic:
    """Rows (ja4, asn, requests of the older days, requests of the held-out ones)."""
    t = Traffic.from_rows([(ja, asn, "|Chrome/|", "GET", "/api/", old + new, 0, 0, 0) for ja, asn, old, new in rows])
    t.n_holdout = np.array([new for *_, new in rows], dtype=np.int64)
    t.sample_interval = interval
    return t


def test_the_bound_is_computed_on_what_was_observed() -> None:
    rows = [("a", 1, 899_000, 99_000), ("b", 2, 900, 100)]
    full, sample = history(rows), history(rows, interval=100)
    k, upper = engine._collateral(full, full.mask({"asn": 2}), Thresholds(holdout_days=0))
    k100, upper100 = engine._collateral(sample, sample.mask({"asn": 2}), Thresholds(holdout_days=0))
    assert k == k100 == 1_000 and upper == pytest.approx(wilson_upper(1_000, 999_000))
    assert upper100 == pytest.approx(wilson_upper(10, 9_990)) and upper100 > 1.5 * upper
    # clustering is only taken off when asked for
    sample.clustering = 50.0
    assert engine._collateral(sample, sample.mask({"asn": 2}), Thresholds(holdout_days=0))[1] == upper100
    assert engine._collateral(sample, sample.mask({"asn": 2}), Thresholds(holdout_days=0, cluster_cap=50))[1] > upper100


def test_the_recent_days_check_the_rule_and_take_no_part_in_choosing_it() -> None:
    base = history([("a", 1, 300_000, 50_000), ("b", 2, 0, 400)])
    mask, th = base.mask({"asn": 2}), Thresholds()
    assert engine._collateral(base, mask, th) == (400, pytest.approx(wilson_upper(0, 300_000)))
    confirmed = engine._confirmed(base, mask, th)
    assert confirmed is not None and confirmed[:2] == (400, 50_400) and confirmed[2] > th.max_collateral
    # too little on either side to say anything: nothing is held out
    assert engine._held_out(history([("a", 1, 300_000, 2_000)]), th) is None
    assert engine._held_out(history([("a", 1, 2_000, 300_000)]), th) is None
    assert engine._held_out(base, Thresholds(holdout_days=0)) is None


def test_how_ordinary_it_is_to_arrive_with_something_never_seen() -> None:
    base = history([("a", 1, 100_000, 9_000), ("b", 2, 0, 1_000)])
    assert engine._novelty(base, ("asn",), Thresholds()) == pytest.approx(0.1)
    assert engine._novelty(base, ("method",), Thresholds()) == 0.0
    assert engine._novelty(base, ("ja4", "asn"), Thresholds()) == pytest.approx(0.1)


def _events(ip: str, ja4: str, ua: str, asn: int, path: str, status: int, n: int) -> list[dict[str, Any]]:
    return [
        {
            "ip": f"{ip}{i % 40}",
            "asn": asn,
            "ja4": ja4,
            "ua": ua,
            "method": "GET",
            "path": f"{path}/{ip}-{i}",
            "status": status,
        }
        for i in range(n)
    ]


def _window(events: list[dict[str, Any]]) -> Traffic:
    c = WindowBuilder(Normalizer(["/api/"]), per_record=True)
    for e in events:
        c.add_event(e)
    return c.traffic()


def test_a_new_version_that_fails_gets_no_rule_but_an_explanation() -> None:
    usual = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
    base = history([(usual, asn, 40_000, 7_000) for asn in (64496, 64497, 64498)])
    window = _window(
        [
            *(e for asn in (64496, 64497, 64498) for e in _events("v", usual, "Chrome/", asn, "/api/x", 200, 200)),
            *(
                e
                for asn in (64496, 64497, 64498)
                for e in _events(f"new{asn}", NEW, "okhttp/", asn, "/api/x", 401, 100)
            ),
        ]
    )
    res = engine.analyze(window, base)
    assert res.decision == engine.ALERT_WITHOUT_RULE and res.rule is None
    assert getattr(res.reason, "code", "") == "new_client_version"


def test_a_rule_never_seen_is_said_to_have_no_history() -> None:
    usual = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
    base = history([(usual, 64496, 90_000, 15_000)])
    window = _window(
        [
            *_events("v", usual, "Chrome/", 64496, "/api/x", 200, 500),
            *_events("bad", NEW, "curl/", 64999, "/nope", 404, 300),
        ]
    )
    res = engine.analyze(window, base)
    assert res.decision == engine.ALERT_WITH_RULE
    assert res.bound["no_history"] and res.bound["history_requests"] == 105_000 and res.bound["recent_matches"] == 0
    brief = brief_of({"data": stored_data(res) | {"facts": {"history_days": 7}}, "decision": res.decision,
                      "rule": res.rule, "brief": None})  # fmt: skip
    assert "lack of history" in brief["impact"]


def test_windows_remember_how_they_were_sampled_and_the_baseline_says_it(tmp_path: Path) -> None:
    builder = WindowBuilder(Normalizer(["/"]))
    for i in range(20):
        builder.add_event(
            {"ip": f"c{i % 4}", "method": "GET", "path": "/", "status": 200, "asn": 1, "n": 100, "sample": 10}
        )
    t = builder.traffic()
    assert t.total == 2_000 and t.sample_interval == 10
    assert engine.clustering(t) == pytest.approx(50)  # four clients, 50 observed requests each
    db = Store(tmp_path / "s.db")
    start = 40 * DAY
    with db.transaction():
        db.save_window("s", start - 3 * DAY, t.aggregate(), "history", clustering=engine.clustering(t))
        db.save_window("s", start - DAY + 3_600, t.aggregate(), "history")
    base = db.baseline("s", start, 7, holdout_days=1)
    assert base.total == 4_000 and base.sample_interval == pytest.approx(10) and base.clustering == pytest.approx(50)
    assert base.n_holdout is not None and int(base.n_holdout.sum()) == 2_000
    assert db.baseline("s", start, 7).n_holdout is None
    db.close()


class _Api:
    def __init__(self, with_interval: bool):
        self.with_interval, self.queries = with_interval, list[str]()

    def graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        if "settings" in query:
            limits = {"enabled": True, "maxDuration": 3_600, "maxPageSize": 100, "notOlderThan": 10**6}
            return {"settings": {"httpRequestsAdaptiveGroups": limits}}
        self.queries.append(query)
        if "sampleInterval" in query and not self.with_interval:
            raise _NoSampleInterval("no such field")
        group: dict[str, Any] = {"count": 500, "dimensions": {"clientIP": "x"}}
        if "sampleInterval" in query:
            group["avg"] = {"sampleInterval": 10}
        return {"httpRequestsAdaptiveGroups": [group]}


def test_cloudflare_counts_carry_the_requests_observed() -> None:
    assert next(iter(Analytics(_Api(True), "z", False).read(0, 600)))["sample"] == 50  # type: ignore[arg-type]
    old = _Api(False)
    source = Analytics(old, "z", False)  # type: ignore[arg-type]
    assert next(iter(source.read(0, 600)))["sample"] == 500
    list(source.read(600, 1_200))
    assert sum("sampleInterval" in q for q in old.queries) == 1  # it is not asked for again
    assert _observed({"count": 3, "avg": {"sampleInterval": 100}}) == 1 and _observed({"count": 3}) == 3


def test_the_new_thresholds_can_be_configured() -> None:
    assert {"holdout_days", "max_novelty", "cluster_cap", "min_observed"} <= set(THRESHOLD_LIMITS)
    for name in ("holdout_days", "max_novelty", "cluster_cap", "min_observed"):
        kind, low, high = THRESHOLD_LIMITS[name]
        assert low <= kind(getattr(Thresholds(), name)) <= high
