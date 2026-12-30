"""Findings of the review of 0.3.0 in the normalization and the engine."""

from __future__ import annotations

import tracemalloc
from typing import Any

import numpy as np
import pytest

from centinela import engine
from centinela.engine import Thresholds, analyze
from centinela.evaluation import table
from centinela.model import Normalizer, Rule, Traffic, WindowBuilder
from centinela.simulator import CHROME_UA, GO, SENSITIVE, window
from centinela.sources import FIELD_TEMPLATES, rename_fields

PARTNER = "t13d1111h2_abcdefabcdef_abcdefabcdef"


def _request(ip: str, asn: int, ja4: str, ua: str, path: str, status: int, hostil: bool = True) -> dict[str, Any]:
    return {"ip": ip, "asn": asn, "ja4": ja4, "ua": ua, "method": "GET", "path": path, "status": status,
            "hostile": hostil}  # fmt: skip


def _three_identities(for_each: int = 400) -> list[dict[str, Any]]:
    r = np.random.default_rng(1)
    uas = ("curl/8.5", "python-requests/2.31", "Go-http-client/2.0")
    return [
        _request(f"a{i}_{k % 50}", 64601 + i, f"t13d190900_222222222222_eeeeeeeeeee{i}", uas[i],
                  f"/s{r.integers(10**6)}", 404)
        for i in range(3) for k in range(for_each)
    ]  # fmt: skip


def test_c3_coverage_is_over_the_whole_excess(base: Traffic) -> None:
    attack = _three_identities()
    evs = window("quiet", 5) + attack
    res = analyze(table(evs), base, sensitive=SENSITIVE)
    assert res.decision == engine.ALERT_WITH_RULE and res.rule
    real_ones = table(attack)
    for rule, coverage in [(res.rule, res.coverage), *((o.rule, o.coverage) for o in res.extra_rules)]:
        covered_one = real_ones.n[real_ones.mask(rule)].sum() / real_ones.total
        assert coverage == pytest.approx(covered_one, abs=0.08), rule
    # the three rules are needed, and together they do cover it
    assert len(res.extra_rules) == 2 and res.combined_coverage > 0.85
    m = real_ones.mask(res.rule)
    for o in res.extra_rules:
        m |= real_ones.mask(o.rule)
    assert real_ones.n[m].sum() / real_ones.total > 0.95


def test_c3_no_proposal_if_three_rules_are_not_enough(base: Traffic) -> None:
    r = np.random.default_rng(1)
    attack = [
        _request(f"a{i}_{k}", 64601 + i, f"t13d190900_222222222222_{i:012d}", f"curl/{i}", f"/s{r.integers(10**6)}",
                  404)
        for i in range(12) for k in range(100)
    ]  # fmt: skip
    res = analyze(table(window("quiet", 5) + attack), base, sensitive=SENSITIVE)
    assert res.decision == engine.ALERT_WITHOUT_RULE and res.rule is None and not res.extra_rules


def test_c4_excluded_window_traffic_counts_so_it_is_not_touched(base: Traffic) -> None:
    r = np.random.default_rng(1)
    partner = [_request(f"s{k % 5}", 64700, PARTNER, "okhttp/4", "/api/search", 200, False) for k in range(300)]
    attack = [_request(f"a{k % 2}", 64700, GO, CHROME_UA, f"/s{r.integers(10**6)}", 404) for k in range(900)]
    window_ = table(window("quiet", 5) + partner + attack)
    exception_rule = Rule.of({"ja4": PARTNER})
    res = analyze(window_, base, allowed_conditions=["asn"], sensitive=SENSITIVE, exceptions=[exception_rule])
    assert res.decision == engine.ALERT_WITHOUT_RULE and res.rule is None
    # if the window arrives already filtered for another reason, the protected one is passed apart
    without_partner = window_.filter_(~window_.mask(exception_rule))
    res = analyze(
        without_partner, base, allowed_conditions=["asn"], exceptions=[exception_rule], protected_window=window_
    )
    assert res.rule is None


def test_c6_records_without_path_or_method_are_invalid() -> None:
    c = WindowBuilder(Normalizer(["/api/"]))
    for record in ({"status": 404}, {"status": 404, "method": "GET"}, {"status": 404, "path": "/x"},
                     {"status": 404, "method": "GET", "path": ""}, {"status": 404, "method": "", "path": "/x"}):  # fmt: skip
        c.add_event(rename_fields(record, FIELD_TEMPLATES["normalized"]))
    assert (c.valid_count, c.invalid) == (0, 5)


def test_c8_without_ip_no_single_client_is_made_up(base: Traffic) -> None:
    evs = [{k: v for k, v in e.items() if k != "ip"} for e in window("scanner", 5)]
    res = analyze(table(evs), base, allowed_conditions=["method"], sensitive=SENSITIVE)
    assert res.decision == engine.ALERT_WITHOUT_RULE and "a single client" not in res.reason
    assert res.measurements["clients"] == 0 and res.measurements["top_client_pct"] == 0


def test_c9_high_cardinality_without_quadratic_memory(base: Traffic) -> None:
    rows = table(window("quiet", 5)).rows()
    rows += [(f"t13d1909{i % 256:02x}_{i:012x}_{i:012x}", 64505, "", "GET", "", 1, 1, 1, 0) for i in range(200_000)]
    v = Traffic.from_rows([(*f, 0, "ip", "/x") for f in rows])
    tracemalloc.start()
    try:
        res = analyze(v, base, sensitive=SENSITIVE)
        spike = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert res.decision in (engine.ALERT_WITHOUT_RULE, engine.ALERT_WITH_RULE)
    assert spike < 500 * 2**20, f"{spike / 2**20:.0f} MB"


def test_c20_persistence_spread_across_sensitive_paths(base: Traffic) -> None:
    attack = [
        _request(f"a{k}", 64505 + k % 2, "t13d1812h1_333333333333_ffffffffffff", CHROME_UA, SENSITIVE[k % 3], 401)
        for k in range(900)
    ]
    res = analyze(table(window("quiet", 5) + attack), base, sensitive=SENSITIVE)
    assert res.signals["sensitive_path"] and res.measurements["sensitive_path"] in SENSITIVE


def test_c2_an_ignored_field_is_used_nowhere(base: Traffic) -> None:
    res = analyze(table(window("scanner", 40)), base, sensitive=SENSITIVE, ignored=["path"])
    assert all(s.field != "path" for s in res.shifts) and not res.signals["sensitive_path"]
    assert res.rule is None or "path" not in res.rule.as_dict()


def test_c21_collateral_is_checked_on_the_other_half(base: Traffic) -> None:
    window_ = table(window("scanner", 40))
    without = analyze(window_, base, sensitive=SENSITIVE)
    assert without.rule
    # the same traffic that matches the rule, concentrated on the odd days of the history
    attack = table([e for e in window("scanner", 41) if e["hostile"]]).aggregate()
    mix = Traffic.from_rows(base.rows() + attack.rows()[:1])
    mix.n[-1] = max(1, int(base.total * 0.0007))
    mix.n_even = np.zeros(len(mix.n), dtype=np.int64)
    mix.n_even[:-1] = mix.n[:-1] // 2
    k = int(mix.n[-1])
    res = analyze(window_, mix, sensitive=SENSITIVE)
    if res.rule and mix.mask(res.rule)[-1]:
        assert res.collateral_upper >= engine.wilson_upper(k, int((mix.n - mix.n_even).sum())) - 1e-9


def test_c22_same_weekday(base: Traffic) -> None:
    window_ = table(window("campaign", 3))
    normal = engine.shifts(window_, base, Thresholds())
    assert any(s.field == "path" and s.value == "/product/" for s in normal)
    # if this day of the week is always like this, it is not a shift
    having = base.filter_(np.ones(len(base.n), dtype=bool))
    having.n_weekday = np.where(having.condition("path", "/product/"), having.n, having.n // 20)
    assert not any(s.field == "path" and s.value == "/product/" for s in engine.shifts(window_, having, Thresholds()))
