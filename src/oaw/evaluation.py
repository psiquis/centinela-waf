"""Measures the whole engine against simulated traffic with seeds not used while programming it."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import numpy as np

from oaw.engine import ALERT_WITH_RULE, ALERT_WITHOUT_RULE, VOLUME_ALERT, Thresholds, analyze, volume_spike
from oaw.model import Normalizer, Rule, Traffic, WindowBuilder
from oaw.simulator import (
    APP,
    APP_UA,
    ATTACKS,
    CHROME,
    CHROME_UA,
    HOME,
    INNOCENT,
    NEW_APP,
    PATHS,
    SENSITIVE,
    TENANTS,
    Event,
    _ev,
    legit,
    week,
    window,
)
from oaw.waf import CONDITIONS, REGISTRY


def table(events: list[Event], actors: Sequence[Mapping[str, Any]] = ()) -> Traffic:
    c = WindowBuilder(Normalizer([*PATHS, *SENSITIVE], ["MyShop/"]), actors=actors, per_record=True)
    for e in events:
        c.add_event(e)
    return c.traffic()


def base_of(events: list[tuple[int, Event]]) -> Traffic:
    """Baseline like the one coming out of the database: aggregated and with even-day figures apart."""
    base = table([e for _, e in events]).aggregate()
    pairs = table([e for t, e in events if (t // 86_400) % 2 == 0]).aggregate()
    key = dict(zip((f[:5] for f in pairs.rows()), pairs.n.tolist(), strict=True))
    base.n_even = np.array([key.get(f[:5], 0) for f in base.rows()], dtype=np.int64)
    return base


def _covers(events: list[Event], rule: Rule) -> tuple[float, float]:
    """Share of hostile and of legitimate traffic matching the rule."""
    m, h = table(events).mask(rule), np.array([e["hostile"] for e in events])
    return (float(m[h].mean()) if h.any() else 0.0), float(m[~h].mean())


# --- what the reviewer tried and the simulator did not include ----------------------------------

Generator = Callable[[np.random.Generator, int], list[Event]]
_B2B_CLOUD, _BING, _DAST = 64600, 8075, 64700
# what a team would have registered. The failing app is not there: that is what reporting a deployment is for
ACTORS = (
    {"asn": _B2B_CLOUD, "ua": "", "note": "B2B integration"},
    {"asn": _BING, "ua": "bingbot", "note": "Bing crawler"},
    {"asn": _DAST, "ua": "python-requests", "note": "contracted DAST"},
)


def _browsers(r: np.random.Generator, n: int, path: str, status: int, *, method: str = "GET") -> list[Event]:
    """Requests with the fingerprint, User-Agent and network of the usual visitors."""
    out = []
    for _ in range(n):
        ja4, ua = TENANTS[r.choice(3, p=(0.6, 0.3, 0.1))]
        out.append(_ev(f"z{r.integers(100_000)}", r.choice(HOME), ja4, ua, method, path, status, True))
    return out


def _b2b(r: np.random.Generator, n: int) -> list[Event]:
    return [
        _ev(f"b{r.integers(3)}", _B2B_CLOUD, "t13d1011h2_999999999999_aaaaaaaaaaaa", "Java/17.0.9", "GET",
            f"/api/orders/{r.integers(10**6)}", 404 if r.random() < 0.35 else 200, False)
        for _ in range(int(n * 0.25))
    ]  # fmt: skip


def _crawler(r: np.random.Generator, n: int) -> list[Event]:
    out = []
    for _ in range(int(n * 0.2)):
        path = f"/old/{r.integers(10**5)}" if r.random() < 0.6 else f"/product/{r.integers(900)}"
        out.append(_ev(
            f"g{r.integers(30)}", _BING, "t13d1516h2_777777777777_121212121212",
            "Mozilla/5.0 (compatible; bingbot/2.0)", "GET", path, 404 if r.random() < 0.6 else 200, False,
        ))  # fmt: skip
    return out


def _looping_app(r: np.random.Generator, n: int) -> list[Event]:
    ua = APP_UA.replace("8.2", "9.0")
    return [
        _ev(f"u{r.integers(8000)}", r.choice(HOME), NEW_APP, ua, "POST" if r.random() < 0.5 else "GET",
            "/login" if r.random() < 0.5 else "/api/payment", 401, False)
        for _ in range(int(n * 0.3))
    ]  # fmt: skip


def _dast(r: np.random.Generator, n: int) -> list[Event]:
    return [
        _ev("m1", _DAST, "t13d1011h2_abcabcabcabc_abcabcabcabc", "python-requests/2.32", "GET",
            f"/health/{r.integers(10**4)}" if r.random() < 0.5 else "/login", 404 if r.random() < 0.5 else 200, False)
        for _ in range(int(n * 0.15))
    ]  # fmt: skip


def _rotating_fingerprint(r: np.random.Generator, n: int) -> list[Event]:
    out = []
    for i in range(int(n * 0.4)):
        ja4 = f"t13d{r.integers(10, 30):02d}{r.integers(10, 20):02d}h2_{r.integers(16**12):012x}_{r.integers(16**12):012x}"
        ua = TENANTS[r.integers(3)][1]
        out.append(_ev(f"p{i}", r.choice(HOME), ja4, ua, "GET", f"/s{r.integers(10**6)}", 404, True))
    return out


def _scraping(r: np.random.Generator, n: int) -> list[Event]:
    return [
        _ev(f"s{r.integers(5000)}", r.choice(HOME), APP, APP_UA, "GET", f"/api/catalog/{r.integers(10**6)}", 200, True)
        for _ in range(int(n * 0.43))
    ]


_UPDATED_BROWSER, _CORPORATE, _GOOGLE = "t13d1517h2_8daaf6152771_b0da82dd1658", 64650, 15169


def _browser_update(r: np.random.Generator, n: int) -> list[Event]:
    """A browser update changes the fingerprint of many visitors just as a static file starts to fail for them."""
    out = []
    for e in legit(r, n):
        if e["ja4"] != CHROME:
            continue
        e = {**e, "ja4": _UPDATED_BROWSER}
        out.append(e)
        if r.random() < 0.5:  # the file the new version asks for is not there
            out.append({**e, "method": "GET", "path": "/assets/polyfill.js", "status": 404})
    return out


def _expired_passwords(r: np.random.Generator, n: int) -> list[Event]:
    """One company, many employees behind the same network, passwords that have just expired."""
    return [
        _ev(f"e{r.integers(200)}", _CORPORATE, CHROME, CHROME_UA, "POST", "/login",
            401 if r.random() < 0.6 else 200, False)
        for _ in range(int(n * 0.2))
    ]  # fmt: skip


def _recrawl(r: np.random.Generator, n: int) -> list[Event]:
    out = []
    for _ in range(int(n * 0.2)):
        removed = r.random() < 0.6
        out.append(_ev(
            f"gb{r.integers(30)}", _GOOGLE, "t13d1516h2_444444444444_343434343434",
            "Mozilla/5.0 (compatible; Googlebot/2.1)", "GET",
            f"/old/{r.integers(10**5)}" if removed else f"/product/{r.integers(900)}", 404 if removed else 200, False,
        ))  # fmt: skip
    return out


EXTENDED: dict[str, tuple[str, str, Generator]] = {
    "browser_update_broken_asset": (
        "legitimate", "browser update (new JA4) while a static file answers 404", _browser_update,
    ),
    "corporate_expired_passwords": (
        "legitimate", "one company network with expired passwords, 60% of 401 on the login", _expired_passwords,
    ),
    "googlebot_recrawl": ("legitimate", "Googlebot on removed URLs, 60% of 404", _recrawl),
    "b2b_with_404": ("legitimate", "monthly B2B integration from the cloud, 35% of 404", _b2b),
    "crawler_removed_urls": ("legitimate", "bingbot on removed URLs, 60% of 404", _crawler),
    "new_app_401_loop": ("legitimate", "new app version with a 401 loop", _looping_app),
    "contracted_dast": ("legitimate", "contracted DAST, python-requests from one IP", _dast),
    "browser_flood": (
        "attack", "L7 flood with real browsers, GET / with 200, 5 times the volume",
        lambda r, n: _browsers(r, n * 5, "/", 200),
    ),
    "stuffing_200": (
        "attack", "mimicking credential stuffing, login answers 200",
        lambda r, n: _browsers(r, int(n * 0.43), "/login", 200, method="POST"),
    ),
    "stuffing_302": (
        "attack", "mimicking credential stuffing, login answers 302",
        lambda r, n: _browsers(r, int(n * 0.43), "/login", 302, method="POST"),
    ),
    "scraping_app_fingerprint": ("attack", "API scraping with the app fingerprint", _scraping),
    "rotating_fingerprint_scanner": ("attack", "scanner changing JA4 on every connection", _rotating_fingerprint),
}  # fmt: skip
VOLUME_WINDOWS = 60  # quiet windows to compare volume against


def _volume_series(seed: int) -> tuple[list[int], dict[str, list[int]], dict[str, list[int]]]:
    """Quiet windows of the same size as those being evaluated.

    The simulated week has about 360 requests per window and the test windows between 1,200 and 3,200:
    comparing them would give volume spikes that do not exist.
    """
    totals_list: list[int] = []
    requests: dict[str, list[int]] = {r: [] for r in SENSITIVE}
    failures: dict[str, list[int]] = {r: [] for r in SENSITIVE}
    for k in range(VOLUME_WINDOWS):
        t = table(window("quiet", seed + k))
        totals_list.append(t.total)
        for path in SENSITIVE:
            m = t.condition("path", path)
            requests[path].append(int(t.n[m].sum()))
            failures[path].append(int(t.e4xx[m].sum()))
    return totals_list, requests, failures


def evaluate_extended(waf: str, repetitions: int, seed: int) -> dict[str, Any]:
    """Scenarios with legitimate errors and attacks that look like visitors. Nothing tuned."""
    th = Thresholds()
    out: dict[str, Any] = {
        name: {"type": kind, "what": what, **{
            mode: {"decisions": Counter(), "with_volume_signal": 0, "rules": Counter()}
            for mode in ("without_actors", "with_actors")
        }}
        for name, (kind, what, _) in EXTENDED.items()
    }  # fmt: skip
    base = Traffic.from_rows([])
    series_ = _volume_series(seed + 500_000)
    for i in range(repetitions):
        if i % 10 == 0:
            base = base_of(week(seed + 300_000 + i, 7 * 86_400))
        for j, (name, (_, _, generate)) in enumerate(EXTENDED.items()):
            r = np.random.default_rng(seed + 400_000 + i * 100 + j)
            n = int(r.integers(1200, 3200))
            evs = legit(r, n) + generate(r, n)
            for mode, actors in (("without_actors", ()), ("with_actors", ACTORS)):
                t = table(evs, actors)
                res = analyze(
                    t, base, allowed_conditions=CONDITIONS[waf], accepts=REGISTRY[waf].accepts, sensitive=SENSITIVE,
                    thresholds=th,
                )  # fmt: skip
                normal = t if t.known is None else t.filter_(t.known == 0)
                spike = volume_spike(normal, SENSITIVE, *series_, th)
                decision = res.decision
                if spike and decision not in (ALERT_WITH_RULE, ALERT_WITHOUT_RULE):
                    decision = VOLUME_ALERT
                tally = out[name][mode]
                tally["decisions"][decision] += 1
                tally["with_volume_signal"] += spike is not None
                if res.rule:
                    tally["rules"][str(res.rule)] += 1
    for x in out.values():
        for mode in ("without_actors", "with_actors"):
            x[mode]["decisions"] = dict(x[mode]["decisions"])
            x[mode]["rules"] = dict(x[mode]["rules"].most_common(2))
    return {"repetitions": repetitions, "known_actors": [dict(a) for a in ACTORS], "scenarios": out}


def evaluate_scenarios(waf: str = "cloudflare", repetitions: int = 60, seed: int = 900_000) -> dict[str, Any]:
    op: dict[str, Any] = {
        "allowed_conditions": CONDITIONS[waf], "accepts": REGISTRY[waf].accepts, "sensitive": SENSITIVE,
    }  # fmt: skip
    decisions: dict[str, Counter[str]] = defaultdict(Counter)
    th = Thresholds()
    series_ = _volume_series(seed + 500_000)
    coverage, damage = defaultdict(list), defaultdict(list)
    base = Traffic.from_rows([])
    for i in range(repetitions):
        if i % 10 == 0:
            base = base_of(week(seed + i, 7 * 86_400))
        for j, esc in enumerate((*ATTACKS, *INNOCENT)):
            s = seed + 1_000 + i * 100 + j
            evs = window(esc, s)
            t = table(evs)
            res = analyze(t, base, **op)
            decision = res.decision
            if decision not in (ALERT_WITH_RULE, ALERT_WITHOUT_RULE) and volume_spike(t, SENSITIVE, *series_, th):
                decision = VOLUME_ALERT
            decisions[esc][decision] += 1
            if res.rule:
                coverage[esc].append(_covers(evs, res.rule)[0])
                # damage is measured on legitimate traffic the engine has not seen
                next_day = window(esc if esc in INNOCENT else "quiet", s + 50)
                damage[esc].append(_covers(next_day, res.rule)[1])
    slow_ones: dict[float, int] = {}
    for share in (0.01, 0.02, 0.03, 0.04, 0.05, 0.10):
        slow_ones[share] = sum(
            analyze(table(window("rotating_agent", seed + 90_000 + k, attack_share=share)), base, **op).rule is not None
            for k in range(20)
        )
    return {
        "waf": waf, "repetitions": repetitions, "decisions": {k: dict(v) for k, v in decisions.items()},
        "coverage": {k: float(np.mean(v)) for k, v in coverage.items()},
        "max_damage": {k: float(np.max(v)) for k, v in damage.items()},
        "slow_detected_of_20": slow_ones,
        "extended": evaluate_extended(waf, min(repetitions, 20), seed),
    }  # fmt: skip
