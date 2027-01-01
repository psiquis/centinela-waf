from __future__ import annotations

import numpy as np
import pytest

from oaw import engine
from oaw.brief import codes, stored_data
from oaw.engine import Thresholds, analyze, cohen_h, wilson_upper
from oaw.evaluation import evaluate_scenarios, table
from oaw.i18n import server_text
from oaw.model import FIELDS, Normalizer, Rule, Traffic, WindowBuilder
from oaw.simulator import ATTACKS, GO, NEW_APP, SENSITIVE, window
from oaw.waf import CONDITIONS, REGISTRY


def test_wilson_and_cohen() -> None:
    assert wilson_upper(0, 0) == 1.0
    assert wilson_upper(0, 3_000) > 0.001 > wilson_upper(0, 4_000)
    assert wilson_upper(10, 100) == pytest.approx(0.1744, abs=1e-3)
    assert cohen_h(0.5, 0.5) == 0
    assert cohen_h(0.28, 0.001) > cohen_h(0.68, 0.40)


@pytest.mark.parametrize("scenario", [a for a in ATTACKS if a != "mimic"])
@pytest.mark.parametrize("waf", CONDITIONS)
def test_attacks_with_rule(base: Traffic, scenario: str, waf: str) -> None:
    evs = window(scenario, 5)
    r = analyze(
        table(evs), base, allowed_conditions=CONDITIONS[waf], accepts=REGISTRY[waf].accepts, sensitive=SENSITIVE
    )
    if "ja4" not in CONDITIONS[waf] and not r.rule:  # without the fingerprint some attacks cannot be told apart
        assert r.decision == engine.ALERT_WITHOUT_RULE and r.reason
        return
    assert r.decision == engine.ALERT_WITH_RULE and r.rule
    assert set(r.rule.as_dict()) <= set(CONDITIONS[waf])
    m, h = table(evs).mask(r.rule), np.array([e["hostile"] for e in evs])
    assert m[h].mean() > 0.9 and m[~h].mean() < 0.005
    assert r.collateral_upper <= 0.001


def test_mimic_alerts_without_rule(base: Traffic) -> None:
    r = analyze(table(window("mimic", 5)), base, sensitive=SENSITIVE)
    assert r.decision == engine.ALERT_WITHOUT_RULE and r.rule is None and r.reason


@pytest.mark.parametrize("scenario", ["quiet", "campaign", "app_version"])
@pytest.mark.parametrize("seed", range(5))
def test_innocent_traffic_raises_no_alert(base: Traffic, scenario: str, seed: int) -> None:
    r = analyze(table(window(scenario, 100 + seed)), base, sensitive=SENSITIVE)
    assert r.decision in (engine.NO_ALERT, engine.NOT_HOSTILE)


def test_new_version_shifts_but_is_not_hostile(base: Traffic) -> None:
    r = analyze(table(window("app_version", 3)), base, sensitive=SENSITIVE)
    assert NEW_APP in [s.value for s in r.shifts]
    assert r.decision == engine.NOT_HOSTILE


def test_exception_neither_alerts_nor_is_touched(base: Traffic) -> None:
    v = table(window("scanner", 5))
    r = analyze(v, base, sensitive=SENSITIVE, exceptions=[Rule.of({"ja4": GO})])
    assert r.decision == engine.NO_ALERT


def test_inexpressible_condition_gives_alert_without_rule(base: Traffic) -> None:
    r = analyze(table(window("scanner", 5)), base, allowed_conditions=["method"], sensitive=SENSITIVE)
    assert r.decision == engine.ALERT_WITHOUT_RULE


def test_a_value_the_waf_does_not_express_never_goes_into_a_rule(base: Traffic) -> None:
    v = table(window("scanner", 5))
    usual = analyze(v, base, sensitive=SENSITIVE)
    assert usual.rule
    refused = usual.rule.conditions[0]
    r = analyze(v, base, sensitive=SENSITIVE, accepts=lambda c, value: (c, value) != refused)
    rules = [x for x in (r.rule, *(e.rule for e in r.extra_rules)) if x]
    assert all(refused not in x.conditions for x in rules)
    none = analyze(v, base, sensitive=SENSITIVE, accepts=lambda c, value: False)
    assert none.decision == engine.ALERT_WITHOUT_RULE and none.rule is None


def test_short_history_gives_no_opinion(base: Traffic) -> None:
    r = analyze(
        table(window("scanner", 5)), base.filter_(np.arange(len(base.n)) < 1), thresholds=Thresholds(min_baseline=10**9)
    )
    assert r.decision == engine.INSUFFICIENT_BASELINE


def test_deterministic_and_order_independent(base: Traffic) -> None:
    evs = window("scanner", 5)
    a = analyze(table(evs), base, sensitive=SENSITIVE)
    b = analyze(table(evs[::-1]), base, sensitive=SENSITIVE)
    assert a.rule == b.rule and a.decision == b.decision


def test_empty_window(base: Traffic) -> None:
    assert analyze(table([]), base).decision == engine.NO_ALERT


def test_aggregating_does_not_change_counts() -> None:
    t = table(window("scanner", 9))
    a = t.aggregate()
    assert len(a.n) < len(t.n)
    for r in ({"ja4": GO}, {"ua": "Chrome/"}, {"path": "/api/", "method": "GET"}):
        assert t.n[t.mask(r)].sum() == a.n[a.mask(r)].sum()


def test_nested_prefixes_and_tokens() -> None:
    norm = Normalizer(["/api", "/api/payment"])
    assert norm.path_group("/api/payment/1") == "/api/payment" and norm.path_group("/other") == ""
    c = WindowBuilder(norm)
    common = {"method": "GET", "status": 200, "ua": "x HeadlessChrome/1"}
    c.add_event({**common, "path": "/api/payment?x=/login"})
    c.add_event({**common, "path": "/api/view"})
    t = c.traffic()
    assert t.mask({"path": "/api"}).tolist() == [True, True]
    assert t.mask({"path": "/api/payment"}).tolist() == [True, False]
    assert t.mask({"ua": "Chrome/"}).all()  # the same as "contains" would do in the WAF


def test_unreadable_and_hostile_records() -> None:
    c = WindowBuilder(Normalizer([]))
    for bad_value in ({}, {"method": "GET", "path": "/", "status": "x"}, {"method": "GET", "path": "/", "status": 99}):
        c.add_event(bad_value)
    assert c.invalid == 3 and not c.rows
    c.add_event(
        {"method": 'GET" or 1', "path": "/", "status": 200, "ja4": '" or true', "asn": "AS64505", "ua": '"', "n": 3}
    )
    t = c.traffic()
    assert (t.ja4[0], t.asn[0], t.method[0], t.ua[0], t.n[0]) == ("", 64505, "", "", 3)


@pytest.mark.parametrize(
    "bad_one",
    [
        {},
        {"ip": "1.1.1.1"},
        {"ja4": 'x" or 1'},
        {"asn": "64505"},
        {"asn": True},
        {"method": "get"},
        {"path": '/"'},
        {"ua": "a b c"},
    ],
)
def test_rule_rejects_invalid_values(bad_one: dict) -> None:
    with pytest.raises(ValueError):
        Rule.of(bad_one)


def test_small_evaluation() -> None:
    r = evaluate_scenarios("cloudflare", repetitions=2, seed=123)
    assert set(r["decisions"]) == {*ATTACKS, "quiet", "campaign", "app_version"}
    assert max(r["max_damage"].values()) < 0.005
    assert set(FIELDS) == set(CONDITIONS["cloudflare"])


def test_crawler_throttled_with_429_is_not_an_attack(base: Traffic) -> None:
    """Seen in real traffic: it reads articles fast and the WAF already answers it with 429."""
    evs = window("quiet", 5) + [
        {"ip": "a", "asn": 64511, "ja4": "", "ua": "Firefox/78.0", "method": "GET", "path": f"/articulo-{i}/",
         "status": 429 if i % 4 else 200, "hostile": False}
        for i in range(900)
    ]  # fmt: skip
    assert analyze(table(evs), base, sensitive=SENSITIVE).decision == engine.NOT_HOSTILE


def test_single_client_suggests_rate_limit_by_ip(base: Traffic) -> None:
    evs = [{**e, "ip": "a"} if e["hostile"] else e for e in window("scanner", 5)]
    r = analyze(table(evs), base, allowed_conditions=["method"], sensitive=SENSITIVE)
    assert r.decision == engine.ALERT_WITHOUT_RULE and "per-IP" in r.reason and r.measurements["top_client_pct"] >= 90


def _without(base: Traffic, waf: str, scenario: str, **extra: object) -> engine.Result:
    return analyze(
        table(window(scenario, 5)), base, allowed_conditions=CONDITIONS[waf], accepts=REGISTRY[waf].accepts,
        waf_conditions=REGISTRY[waf].conditions, sensitive=SENSITIVE, **extra,  # type: ignore[arg-type]
    )  # fmt: skip


@pytest.mark.parametrize("waf", ["fastly", "azure_appgw", "f5_bigip"])
@pytest.mark.parametrize("scenario", ["reset_abuse", "document_theft"])
def test_the_reason_names_what_this_waf_cannot_express(base: Traffic, waf: str, scenario: str) -> None:
    r = _without(base, waf, scenario)
    assert r.decision == engine.ALERT_WITHOUT_RULE and r.rule is None
    assert getattr(r.reason, "code", "") == "waf_cannot_express_condition"
    assert str(r.reason).startswith("this WAF cannot express the ")
    assert str(r.reason).endswith(", which is what tells this traffic apart")
    assert "JA4" in str(r.reason) or "ASN" in str(r.reason)
    spanish = server_text("es", "waf_cannot_express_condition", r.reason.params, str(r.reason))  # type: ignore[attr-defined]
    assert spanish.startswith("este WAF no puede expresar la ") and "what" not in spanish


def test_what_was_left_out_by_configuration_is_not_blamed_on_the_waf(base: Traffic) -> None:
    r = analyze(
        table(window("scanner", 5)), base, allowed_conditions=["method"], waf_conditions=FIELDS, sensitive=SENSITIVE
    )
    assert "waf_cannot_express" in codes(stored_data(r))
    assert "waf_cannot_express_condition" not in codes(stored_data(r))
