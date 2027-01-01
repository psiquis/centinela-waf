"""Coverage measured on failures, more than one group asked, the options a person may choose and the advice level."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any, cast

import numpy as np
import pytest

from oaw import engine
from oaw import realistic as R
from oaw.brief import stored_data, summary, written_by_engine
from oaw.config import THRESHOLD_LIMITS
from oaw.engine import Option, Result, Thresholds, advise, analyze
from oaw.model import Rule, Traffic
from oaw.waf import CONDITIONS, REGISTRY

SEED = 900_000


@pytest.fixture(scope="module")
def shop() -> R._History:
    return R._History(SEED, "shop", 0, R.SCENARIOS["novel_ja4_10_shop"], Thresholds())


def _window(h: R._History, name: str, k: int) -> tuple[Traffic, Traffic, np.ndarray]:
    """The baseline, the window of repetition ``k`` of a scenario and the label of each of its rows."""
    sc, r = R.SCENARIOS[name], R._seed(SEED, name, 0, k)
    time_of_day = int(r.integers(0, R.DAY_WINDOWS - sc.windows))
    base, _ = h.at(time_of_day)
    s = R._apply(sc.window, r, R.visitors(r, np.array([R.WEEK + time_of_day]), h.site), h.site)
    t, label = R.window_table(r, s)
    return base, t, label


def _analyze(base: Traffic, t: Traffic, **more: Any) -> Result:
    return analyze(
        t, base, allowed_conditions=CONDITIONS["cloudflare"], accepts=REGISTRY["cloudflare"].accepts,
        sensitive=R.SENSITIVE, **more,
    )  # fmt: skip


def test_an_attack_from_many_networks_is_measured_on_the_failures(shop: R._History) -> None:
    """Ten per cent of a large window is far less than half of its excess in requests, which adds up every burst of
    an ordinary client; it is most of its failures in excess."""
    base, t, label = _window(shop, "novel_ja4_10_shop", 0)
    res = _analyze(base, t)
    assert res.rule is not None and res.by_failures and res.coverage >= 0.5
    matched = t.mask(res.rule)
    assert t.n[matched & (label == R.ATTACK)].sum() >= 0.9 * t.n[label == R.ATTACK].sum()
    win = t.aggregate()
    in_requests = int(win.n[win.mask(res.rule)].sum()) / engine.total_excess(win, base, over=t.total)
    assert in_requests < 0.5  # which is why this window had no rule before
    data = stored_data(res)
    assert data["coverage_of"] == "failures"
    facts, _ = summary(data | {"facts": {}}, res.rule)
    assert facts["rule"]["coverage_is_of_failures"] is True
    brief = written_by_engine({"data": data | {"facts": {}}, "rule": res.rule, "decision": res.decision}, "en")
    assert "failed requests in excess" in str(brief)


def test_without_status_the_failures_are_not_used(shop: R._History) -> None:
    base, t, _ = _window(shop, "novel_ja4_10_shop", 0)
    res = _analyze(base, t, without_status=True)
    assert not res.by_failures and "coverage_of" not in stored_data(res)


def test_a_group_from_one_network_is_not_measured_on_the_failures(shop: R._History) -> None:
    """A new crawler, a new integration or a scan you hired also fail from one place. With them the rules against
    new legitimate traffic went from 3 to 18 in 150 windows of the realistic evaluation."""
    base, t, label = _window(shop, "novel_ja4_10_shop", 0)
    one = t.asn.copy()
    one[label == R.ATTACK] = 398_765  # the same attack, all of it from one network never seen
    moved = replace(t, asn=one, _masks={})
    res = _analyze(base, moved)
    assert not res.by_failures
    m = moved.mask({"ja4": R.JA4S[R.NOVEL]})
    assert not engine._several_networks(moved, m) and engine._several_networks(t, t.mask({"ja4": R.JA4S[R.NOVEL]}))


def test_a_set_of_rules_is_measured_on_requests_only() -> None:
    scale = engine._Scale(total=100.0, over=1_000, failing=50.0, fail_rate=0.01)
    rows = [("", 10 + i, "", "GET", "", 20, 18, 9, 0) for i in range(5)]
    win, base = Traffic.from_rows(rows), Traffic.from_rows([("", 1, "", "GET", "", 100_000, 1_000, 0, 0)])
    everything, nothing = np.ones(5, dtype=bool), np.zeros(1, dtype=bool)
    assert scale.of(win, base, everything, nothing, 0.0) == (100.0, 1.0, False)  # covered in requests already
    half = np.array([True, True, False, False, False])
    excess, coverage, by_failures = scale.of(win, base, half, nothing, 0.0)
    assert (excess, by_failures) == (40.0, True) and coverage == pytest.approx(36 / 50)
    assert replace(scale, failing=0.0).of(win, base, half, nothing, 0.0) == (40.0, 0.4, False)


def test_failing_without_probing_is_measured_on_requests() -> None:
    """Errors on paths that exist are also what your own app does when a release breaks: on a third seed, counting
    them gave one more harmful rule against a new version looping on 401."""
    scale = engine._Scale(total=100.0, over=1_000, failing=50.0, fail_rate=0.01)
    base = Traffic.from_rows([("", 1, "", "GET", "", 100_000, 1_000, 0, 0)])
    half, nothing = np.array([True, True, False, False, False]), np.zeros(1, dtype=bool)
    for probing, by_failures in ((0, False), (1, False), (2, True)):
        win = Traffic.from_rows([("", 10 + i, "", "POST", "/login", 20, 18, probing, 0) for i in range(5)])
        assert scale.of(win, base, half, nothing, 0.0)[2] is by_failures
    one_network = Traffic.from_rows([("", 10, "", "GET", "", 20, 18, 9, 0) for _ in range(5)])
    assert scale.of(one_network, base, half, nothing, 0.0) == (40.0, 0.4, False)


def test_the_second_group_is_asked_when_the_first_is_an_ordinary_burst() -> None:
    """On a small bursty site the largest change of a window is often one ordinary client. Asking only that one
    ended the analysis there. It is off by default (1): on a third seed asking two groups took the rules against new
    legitimate traffic from 13 to 24 in 440 windows and the harmful ones from 6 to 9."""
    assert Thresholds().focus_groups == 1
    h = R._History(SEED, "blog", 0, R.SCENARIOS["novel_ja4_30"], Thresholds())
    found = []
    for k in range(6):
        base, t, _ = _window(h, "novel_ja4_30", k)
        one, two = _analyze(base, t), _analyze(base, t, thresholds=Thresholds(focus_groups=2))
        found.append((one.decision, two.decision))
        if one.decision != engine.NOT_HOSTILE:  # the first group was already the attack: nothing changes
            assert (one.decision, one.rule, one.focus) == (two.decision, two.rule, two.focus)
    gained = [x for x in found if x[0] == engine.NOT_HOSTILE and x[1] == engine.ALERT_WITH_RULE]
    assert gained, found
    assert THRESHOLD_LIMITS["focus_groups"] == (int, 1, 5)


def test_every_option_is_a_rule_the_engine_could_have_proposed(shop: R._History) -> None:
    th = Thresholds()
    seen = 0
    for name in ("novel_ja4_10_shop", "novel_ja4_30_shop"):
        for k in range(3):
            base, t, _ = _window(shop, name, k)
            res = _analyze(base, t)
            if res.rule is None:
                assert not res.options and not res.advice and "rule_options" not in stored_data(res)
                continue
            seen += 1
            assert res.options[0] == Option(res.rule, "proposed", res.coverage, res.collateral, res.collateral_upper)
            assert len(res.options) <= 3 and len({str(o.rule) for o in res.options}) == len(res.options)
            mine = set(res.rule.conditions)
            for o in res.options[1:]:
                assert o.collateral_upper <= th.max_collateral and o.coverage >= th.min_coverage
                assert set(o.rule.as_dict()) <= CONDITIONS["cloudflare"]
                other = set(o.rule.conditions)
                if o.kind == "narrower":
                    assert mine < other and o.collateral < res.collateral
                else:
                    assert o.kind == "wider" and other < mine and o.coverage >= res.coverage + 0.05
            stored = stored_data(res)
            assert stored["advice"] == res.advice and res.advice["level"] in engine.LEVELS
            first = stored["rule_options"][0]
            assert set(first) == {
                "rule",
                "coverage_pct",
                "collateral_pct_max",
                "past_traffic_matched_pct",
                "kind",
                "network",
            }
            assert Rule.of(first["rule"]) == res.rule and first["kind"] == "proposed"
            assert first["coverage_pct"] == round(100 * res.coverage, 1)
            # what was already stored under those names stays as it was
            assert all("reason" in x for x in stored["alternatives"]) and "recommendation" not in stored
    assert seen >= 4


def _candidate(conditions: dict[str, str | int], coverage: float, collateral: float) -> engine._Candidate:
    return engine._Candidate(conditions, 100, 100.0, collateral, collateral * 2, False, coverage)


def test_narrower_matches_less_history_and_wider_covers_more() -> None:
    best = _candidate({"asn": 7, "ua": "curl/"}, 0.7, 0.0004)
    passed = [
        best,
        _candidate({"asn": 7, "ua": "curl/", "method": "GET"}, 0.6, 0.0001),
        _candidate({"asn": 7, "ua": "curl/", "path": "/api/"}, 0.65, 0.0004),  # no less history: not an option
        _candidate({"asn": 7, "ua": "curl/", "method": "POST"}, 0.3, 0.0),  # too little of the attack alone
        _candidate({"asn": 7}, 0.72, 0.0005),  # hardly more covered: not worth more collateral
        _candidate({"ua": "curl/"}, 0.9, 0.0005),
        _candidate({"asn": 9}, 0.95, 0.0),  # another rule altogether
    ]
    found = dict(engine._other_options(best, passed, Thresholds()))
    assert found["narrower"].conditions == {"asn": 7, "ua": "curl/", "method": "GET"}
    assert found["wider"].conditions == {"ua": "curl/"}
    assert engine._other_options(best, [best], Thresholds()) == []


STRONG = {"errors": True, "probing": True, "many_paths": True, "no_static_assets": True, "sensitive_path": False}


def _result(**changes: Any) -> Result:
    res = Result(
        engine.ALERT_WITH_RULE, signals=dict(STRONG), measurements={"pct_4xx": 85.0, "pct_probing": 70.0},
        rule=Rule.of({"asn": 64_500}), bound={"no_history": False},
    )  # fmt: skip
    for k, v in changes.items():
        setattr(res, k, v)
    return res


@pytest.mark.parametrize(
    ("changes", "spread", "sampled", "level", "reasons"),
    [
        ({}, True, False, "block", ["probing", "many_networks"]),
        ({}, False, False, "block", ["probing", "rare_in_history"]),
        ({"signals": STRONG | {"probing": False, "sensitive_path": True}}, True, False, "block",
         ["sensitive_path", "many_networks"]),
        ({"signals": STRONG | {"probing": False}}, True, False, "observe", ["only_errors"]),
        ({"network": {"shared_egress": True}, "recommendation": "rate_limit"}, False, False, "observe",
         ["shared_egress", "few_addresses"]),
        ({"recommendation": "rate_limit"}, True, False, "challenge", ["few_addresses"]),
        ({"bound": {"no_history": True}}, False, False, "challenge", ["new_single_network"]),
        ({"bound": {"no_history": True}}, True, False, "block", ["probing", "many_networks"]),
        ({"network": {"matched_pct": 62.0, "sets_apart": []}}, False, False, "challenge", ["wide_in_network"]),
        ({"network": {"matched_pct": 62.0, "sets_apart": ["ua"]}}, False, False, "block", ["probing", "rare_in_history"]),
        ({}, True, True, "challenge", ["sampled_input"]),
        ({"measurements": {"pct_4xx": 30.0, "pct_probing": 10.0}}, True, False, "challenge", ["weak_signals"]),
        ({"signals": {"errors": True, "probing": True}}, True, False, "challenge", ["weak_signals"]),
    ],
)  # fmt: skip
def test_advice_level(changes: dict[str, Any], spread: bool, sampled: bool, level: str, reasons: list[str]) -> None:
    found = advise(_result(**changes), Thresholds(), sampled=sampled, several_networks=spread)
    assert found == {"level": level, "reasons": reasons}


def test_a_set_of_rules_is_never_the_strongest_case() -> None:
    other = engine.PartialRule(Rule.of({"asn": 64_501}), 0.3, 60, 0.0, 0.0002)
    found = advise(_result(extra_rules=[other]), Thresholds(), sampled=False, several_networks=True)
    assert found == {"level": "challenge", "reasons": ["rule_set"]}


def test_the_levels_are_counted_by_the_realistic_evaluation() -> None:
    found = R.evaluate_realistic("quick", seed=5, only=("novel_ja4_30", "shared_egress_2ips", "b2b_job"))
    assert set(found["levels"]) == set(engine.LEVELS)
    rules = sum(x["rule"] for x in found["scenarios"].values())
    assert rules and sum(x["rules"] for x in found["levels"].values()) == rules
    for x in found["levels"].values():
        assert x["harmful"] <= x["rules"] and x["on_attack"] + x["on_new_legitimate"] <= x["rules"]
    egress = found["scenarios"]["shared_egress_2ips"]["levels"]
    assert set(egress) <= {"observe"}  # never more than watching where unrelated people share the exit
    assert "advice block: " in R.as_table(found)


def test_requests_of_no_known_network_do_not_make_a_second_one() -> None:
    import numpy as np

    one = SimpleNamespace(asn=np.array([64500, 0]), n=np.array([50, 50]))
    assert not engine._several_networks(cast("Any", one), np.array([True, True]))
    assert not engine._several_networks(cast("Any", one), np.array([False, True]))
