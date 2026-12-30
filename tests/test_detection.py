"""Action of the WAF, 5xx, known actors, volume and context of the alert."""

from __future__ import annotations

from typing import Any

import numpy as np

from centinela import engine
from centinela.engine import Thresholds, analyze, volume
from centinela.model import Normalizer, Rule, WindowBuilder
from centinela.networks import mask_path, network_of
from centinela.simulator import ATTACKS, PATHS, SENSITIVE, window


def build(events: list[dict[str, Any]], **k: Any) -> WindowBuilder:
    c = WindowBuilder(Normalizer([*PATHS, *SENSITIVE], ["MyShop/"]), **k)
    for e in events:
        c.add_event(e)
    return c


def ev(**more: Any) -> dict[str, Any]:
    return {"method": "GET", "path": "/x", "status": 200, "asn": 64500, "ua": "Java/17", **more}


# --- 11: what the WAF has already stopped ----------------------------------------


def test_blocked_or_challenged_is_neither_error_nor_traffic_to_cover() -> None:
    lockouts = ("block", "BLOCK", "managed_challenge", "managedChallenge", "challenge", "CAPTCHA", "deny", "drop")
    c = build([ev(status=403, waf_action=a) for a in lockouts])
    t = c.traffic()
    assert t.total == 0 and c.mitigated == len(lockouts) and c.valid_count == len(lockouts)
    passing = ("allow", "log", "count", "skip", "challengeSolved", "", None)
    c = build([ev(status=403, waf_action=a) for a in passing])
    assert c.traffic().total == len(passing) and not c.mitigated and c.traffic().e4xx.sum() == len(passing)


def test_attack_already_blocked_by_the_waf_raises_no_alert(base: Any) -> None:
    evs = window("scanner", 40)
    stopped = [{**e, "waf_action": "block"} if e["hostile"] else e for e in evs]
    options: dict[str, Any] = {"sensitive": SENSITIVE}
    assert analyze(build(evs).traffic(), base, **options).decision == engine.ALERT_WITH_RULE
    assert analyze(build(stopped).traffic(), base, **options).decision == engine.NO_ALERT


def test_5xx_are_counted_separately() -> None:
    c = build([ev(status=503)] * 3 + [ev(status=404)] * 2 + [ev()] * 5)
    assert c.e5xx == 3 and c.traffic().e4xx.sum() == 2


def test_origin_signal_does_not_count_as_hostile(base: Any) -> None:
    evs = window("quiet", 5) + [ev(path="/api/search", status=503, ja4="", ua="Go-http-client/1.1")] * 3_000
    res = analyze(build(evs).traffic(), base, sensitive=SENSITIVE)
    assert res.decision in (engine.NOT_HOSTILE, engine.NO_ALERT)
    assert res.measurements["pct_5xx"] > 50


def test_paths_without_slash_and_with_domain() -> None:
    c = build([ev(path="api/x?q=1"), ev(path="https://www.example.com:443/api/y?z=2")])
    assert c.traffic().full_path.tolist() == ["/api/x", "/api/y"]


def test_says_which_fields_are_missing() -> None:
    c = build([{"method": "GET", "path": "/x", "status": 200}, {"method": "GET", "status": 200}])
    assert c.missing["asn"] == 2 and c.missing["path"] == 1 and c.missing["method"] == 0


# --- 12: known actors -----------------------------------------------------------


def test_known_actor_neither_fires_nor_is_touched(base: Any) -> None:
    evs = window("scanner", 40)
    attacker = next(e for e in evs if e["hostile"])
    actor = {"asn": attacker["asn"], "ua": "", "note": "DAST contratado"}
    c = build(evs, actors=[actor])
    assert c.known_counts == {0: sum(e["asn"] == attacker["asn"] for e in evs)}
    res = analyze(c.traffic(), base, sensitive=SENSITIVE)
    assert res.decision != engine.ALERT_WITH_RULE


def test_actor_with_asn_and_browser_requires_both() -> None:
    actor = {"asn": 64500, "ua": "java/", "note": "partner"}
    c = build([ev(), ev(asn=64501), ev(ua="curl/8")], actors=[actor])
    assert c.known_counts == {0: 1} and c.traffic().known.tolist() == [1, 0, 0]


def test_context_flags_known_networks_and_masks_paths() -> None:
    assert network_of(15169)[1] and "Google" in network_of(15169)[0]
    assert network_of(16509)[0] and not network_of(16509)[1]
    assert network_of(64500) == ("", False)
    assert mask_path("/reset/9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c") == "/reset/…"
    assert mask_path("/u/ana@example.com/x") == "/u/…/x"
    assert mask_path("/product/123") == "/product/123"
    assert "\n" not in mask_path("/a\nb") and len(mask_path("/a" * 200)) <= 128


# --- 13: volume -----------------------------------------------------------------


def test_volume_fires_only_if_multiplied_and_never_seen() -> None:
    aj = Thresholds()
    normal = [1_000 + 10 * i for i in range(40)]
    assert volume(6_000, normal, aj) == 5.0 or round(volume(6_000, normal, aj) or 0) == 5
    assert volume(2_000, normal, aj) is None  # it does not reach the factor
    assert volume(100, [5] * 40, aj) is None  # few requests in absolute terms
    assert volume(6_000, normal[:5], aj) is None  # not enough baseline
    assert volume(6_000, [*normal, *[7_000] * 10], aj) is None  # already seen at this time of day


def test_simulator_attacks_unchanged_without_actors(base: Any) -> None:
    for name in ATTACKS:
        evs = window(name, 123)
        a = analyze(build(evs).traffic(), base, sensitive=SENSITIVE)
        assert a.decision in (engine.ALERT_WITH_RULE, engine.ALERT_WITHOUT_RULE), name
        if a.rule:
            assert isinstance(a.rule, Rule)
    assert np is not None


def test_extended_evaluation_reports_what_comes_out() -> None:
    from centinela.evaluation import EXTENDED, evaluate_extended

    r = evaluate_extended("cloudflare", 2, 123)
    assert set(r["scenarios"]) == set(EXTENDED) and len(EXTENDED) == 12
    for x in r["scenarios"].values():
        for mode in ("without_actors", "with_actors"):
            assert sum(x[mode]["decisions"].values()) == 2
    # the known actor removes the rule against the partner; volume never brings one
    assert r["scenarios"]["b2b_with_404"]["with_actors"]["rules"] == {}
    assert r["scenarios"]["browser_flood"]["without_actors"]["rules"] == {}
