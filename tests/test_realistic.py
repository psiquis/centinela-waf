"""The realistic evaluation: that its traffic has the properties it claims and that its result can be compared."""

from __future__ import annotations

import json

import numpy as np
import pytest

from oaw import realistic as R
from oaw.cli import main


def test_traffic_is_long_tailed_bursty_and_seasonal() -> None:
    r = np.random.default_rng(1)
    s = R.visitors(r, np.arange(R.WEEK), R.SITES["blog"])
    base, _ = R.aggregated(s)
    assert len(set(base.asn.tolist())) > 1_000 and len(set(base.ja4.tolist())) >= 40
    per_client = s.counts.sum(1)
    assert (per_client**2).sum() / per_client.sum() > 30  # the design effect of counting requests, not clients
    by_window = np.bincount(s.t, weights=per_client, minlength=R.WEEK)
    hour = (np.arange(R.WEEK) % R.DAY_WINDOWS) // 6
    assert by_window[hour == 15].mean() > 2.5 * by_window[hour == 3].mean()
    weekday = (np.arange(R.WEEK) // R.DAY_WINDOWS) < 5
    assert by_window[weekday].mean() > 1.15 * by_window[~weekday].mean()
    # the job of every night is only there at its hour
    nightly = s.ja == R.NIGHTLY
    assert nightly.any() and set(((s.t[nightly] % R.DAY_WINDOWS) // 6).tolist()) <= {2, 3}


def test_sampling_scales_the_counts_back_up() -> None:
    r = np.random.default_rng(2)
    s = R.visitors(r, np.arange(R.DAY_WINDOWS), R.SITES["shop"])
    one_in_ten = R.sampled(r, s, 10)
    assert not (one_in_ten.counts % 10).any() and (one_in_ten.err <= one_in_ten.counts).all()
    assert abs(one_in_ten.total / s.total - 1) < 0.02
    assert len(one_in_ten) < len(s)  # the smallest clients are not in the sample at all


def test_window_keeps_every_request_and_error() -> None:
    r = np.random.default_rng(3)
    s = R.visitors(r, np.array([R.WEEK + 90]), R.SITES["blog"])
    t, label = R.window_table(r, s)
    assert t.total == s.total and int(t.e4xx.sum()) == int(s.err.sum()) and len(label) == len(t.n)
    assert (t.e4xx <= t.n).all() and (t.probing <= t.e4xx).all()


def test_same_seed_same_result() -> None:
    some = ("quiet", "novel_ja4_30", "b2b_job")
    first = R.evaluate_realistic("quick", seed=5, only=some)
    assert first == R.evaluate_realistic("quick", seed=5, only=some)
    assert first != R.evaluate_realistic("quick", seed=6, only=some)


def test_quick_profile_from_the_command_line(capsys: pytest.CaptureFixture[str]) -> None:
    assert {sc.kind for sc in R.SCENARIOS.values()} == {"attack", "benign", "quiet", "selection"}
    assert {sc.interval for sc in R.SCENARIOS.values()} == {1, 10, 100}
    assert main(["evaluate", "--realistic", "quick", "--seed", "5", "--json"]) == 0
    found = json.loads(capsys.readouterr().out)
    assert set(found["scenarios"]) == set(R.QUICK)
    for x in found["scenarios"].values():
        assert x["rule"] + x["alert"] + x["volume"] + x["nothing"] == x["windows"]
        assert x["on_target"] <= x["rule"] and x["harmful"] <= x["rule"]
    table = R.as_table(found).splitlines()
    assert len(table) == len(R.QUICK) + 5 and table[-4].startswith("attacks: rule on target in ")
    assert [line.split(":")[0] for line in table[-3:]] == ["advice observe", "advice challenge", "advice block"]
