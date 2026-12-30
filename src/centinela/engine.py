"""Detection, rule building, replay against history and abstention.

No LLM takes part here. With the same data, the result is always the same.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from centinela.messages import join, msg
from centinela.model import FIELDS, Rule, Traffic

NO_ALERT = "no_alert"
NOT_HOSTILE = "change_not_hostile"
ALERT_WITHOUT_RULE = "alert_without_rule"
ALERT_WITH_RULE = "alert_with_rule"
INSUFFICIENT_BASELINE = "insufficient_baseline"
VOLUME_ALERT = "volume_alert"  # far more traffic than usual: never carries a rule

# «many_paths» and «no_static_assets» only indicate automation: any API client meets
# them, a new version of your app too. At least one of these others is required.
HOSTILE_SIGNALS = ("errors", "probing", "sensitive_path")


@dataclass(frozen=True)
class Thresholds:
    """Thresholds. The defaults are the ones that have been evaluated."""

    max_collateral: float = 0.001  # Wilson upper bound over history
    min_coverage: float = 0.50  # share of the excess the rule must explain
    min_effect: float = 0.35  # Cohen's h to consider something a shift
    min_share: float = 0.03  # minimum share of the window traffic
    min_requests: int = 50
    min_signals: int = 2
    min_baseline: int = 10_000  # history requests below which no opinion is given
    min_weekday_days: int = 14  # days of history from which the same weekday is also compared
    max_rules: int = 3  # when a single one does not cover enough
    volume_factor: float = 3.0  # times the same-hour median from which volume is reported
    min_volume_excess: int = 300  # and with at least this many extra requests


@dataclass(frozen=True)
class Shift:
    field: str
    value: str | int
    before: float
    now: float
    effect: float


@dataclass
class Result:
    decision: str
    shifts: list[Shift] = field(default_factory=list)
    signals: dict[str, bool] = field(default_factory=dict)
    measures: dict[str, Any] = field(default_factory=dict)
    rule: Rule | None = None
    coverage: float = 0.0
    matches: int = 0
    collateral: float = 0.0
    collateral_upper: float = 0.0
    reason: str = ""
    extra_rules: list[PartialRule] = field(default_factory=list)  # rules that complete the main one
    combined_coverage: float = 0.0
    focus: Rule | None = None  # the group the signals come from, even if there is no rule


@dataclass(frozen=True)
class PartialRule:
    rule: Rule
    coverage: float
    matches: int
    collateral: float
    collateral_upper: float


@dataclass
class _Candidate:
    conditions: dict[str, str | int]
    matches: int
    excess: float
    collateral: float
    collateral_upper: float
    touches_exception: bool
    coverage: float = 0.0


def wilson_upper(k: int, n: int, z: float = 1.96) -> float:
    """Upper bound of the Wilson interval for k successes in n trials."""
    if n <= 0:
        return 1.0
    p = k / n
    center = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (center + margin) / (1 + z * z / n))


def cohen_h(p1: float, p0: float) -> float:
    """Effect size between two proportions."""
    return 2 * math.asin(math.sqrt(min(1.0, max(0.0, p1)))) - 2 * math.asin(math.sqrt(min(1.0, max(0.0, p0))))


def _shares(t: Traffic, field_name: str, weights: np.ndarray | None = None) -> dict[str | int, float]:
    """Share of the traffic matching each value usable in a rule."""
    total = int((t.n if weights is None else weights).sum())
    if not total:
        return {}
    distribution = t.distribution(field_name, weights)
    if field_name == "ua":  # each group carries several tokens and a rule looks at just one
        tokens: dict[str, int] = {}
        for group, k in distribution.items():
            for tok in set(group.strip("|").split("|")):
                if tok:
                    tokens[tok] = tokens.get(tok, 0) + k
        return {v: k / total for v, k in tokens.items()}
    return {v: k / total for v, k in distribution.items() if v}


def shifts(win: Traffic, base: Traffic, aj: Thresholds, field_names: Iterable[str] = FIELDS) -> list[Shift]:
    """Values whose share clearly rises against the week, against the same time of day and, if there is
    enough history, against the same weekday."""
    extra_rules = [p for p in (base.n_hour, base.n_weekday) if p is not None and int(p.sum()) >= 2_000]
    out = []
    for field_name in field_names:
        shares_now = _shares(win, field_name)
        before_ts = [_shares(base, field_name), *(_shares(base, field_name, p) for p in extra_rules)]
        for value in sorted(shares_now):
            now = shares_now[value]
            if now < aj.min_share:
                continue
            before = max(d.get(value, 0.0) for d in before_ts)
            effect = cohen_h(now, before)
            if effect >= aj.min_effect:
                out.append(Shift(field_name, value, before, now, effect))
    return sorted(out, key=lambda s: (-s.effect, s.field, str(s.value)))


def total_excess(win: Traffic, base: Traffic, field_names: Iterable[str] = FIELDS) -> float:
    """Requests in the window in excess of what history would predict.

    Each field splits the window into values that do not overlap; for each one, whatever exceeds the noise
    (twice the square root of the expected) is added up, and the field that explains most counts. That way
    three different attackers add up even if no rule covers them all at once.
    """
    nv, nb = win.total, base.total
    largest = 0.0
    for field_name in field_names:
        before = base.distribution(field_name)
        add_up = 0.0
        for value, k in win.distribution(field_name).items():
            expected = before.get(value, 0) / nb * nv
            if k - expected > 2 * math.sqrt(max(expected, 1.0)):
                add_up += k - expected
        largest = max(largest, add_up)
    return largest


MIN_VOLUME_WINDOWS = 12  # same-hour windows below which no opinion on volume is given


def volume(now: int, previous_counts: Sequence[int], aj: Thresholds) -> float | None:
    """By how much the volume has multiplied, if it is worth reporting; otherwise, None.

    ``previous_counts`` are the requests of the same-hour windows on earlier days. It fires when the median
    is multiplied, the absolute excess is large enough and it also goes beyond what had been seen at that
    hour (95th percentile). It says nothing about who is doing it: it never yields a rule.
    """
    if len(previous_counts) < MIN_VOLUME_WINDOWS:
        return None
    median_value, high = (float(x) for x in np.percentile(np.asarray(previous_counts), (50, 95)))
    factor = now / max(median_value, 1.0)
    if factor < aj.volume_factor or now - median_value < aj.min_volume_excess or now <= high:
        return None
    return round(factor, 1)


def volume_spike(
    window: Traffic,
    sensitive: Sequence[str],
    totals_list: Sequence[int],
    requests: Mapping[str, Sequence[int]],
    failures: Mapping[str, Sequence[int]],
    aj: Thresholds,
) -> dict[str, Any] | None:
    """The first thing out of the ordinary: requests or failures on a sensitive path, or the total.

    ``window`` arrives without known or excluded traffic. The three series are those of the same hour on other days.
    """
    series: list[tuple[str, str, int, Sequence[int]]] = []
    for path in sensitive:
        m = window.condition("path", path)
        series.append((path, "requests", int(window.n[m].sum()), requests[path]))
        series.append((path, "errors", int(window.e4xx[m].sum()), failures[path]))
    series.append(("", "requests", window.total, totals_list))
    for path, kind, now, previous_counts in series:
        if factor := volume(now, previous_counts, aj):
            median_value = int(np.median(np.asarray(previous_counts)))
            return {"path": path, "type": kind, "now": now, "median": median_value, "factor": factor}
    return None


def _union(t: Traffic, field_name: str, values: Iterable[str | int]) -> np.ndarray:
    m = np.zeros(len(t.n), dtype=bool)
    for v in values:
        m |= t.condition(field_name, v)
    return m


def _signals(
    win: Traffic, base: Traffic, focus: dict[str, str | int], sensitive: Iterable[str]
) -> tuple[dict[str, bool], dict[str, Any]]:
    """Behavior of the suspicious group. These are numbers, not text the attacker can write."""
    g = win.filter_(win.mask(focus))
    n, nb = g.total, base.total
    p4, b4 = g.e4xx.sum() / n, base.e4xx.sum() / nb
    ps, bs = g.probing.sum() / n, base.probing.sum() / nb
    paths = len(set(g.full_path.tolist())) if g.full_path is not None else 0
    by_ip: dict[str, int] = {}
    if g.ip is not None:
        for ip, k in zip(g.ip.tolist(), g.n.tolist(), strict=True):
            if ip:  # without IPs there is no telling how many clients there are
                by_ip[ip] = by_ip.get(ip, 0) + k
    if 2 * sum(by_ip.values()) < n:  # with fewer than half identified, neither
        by_ip = {}
    clients, largest = len(by_ip), max(by_ip.values(), default=0)
    # persistence may be spread across several sensitive paths: the whole set counts
    sensitive = list(sensitive)
    on_door = _union(g, "path", sensitive)
    share = float(g.n[on_door].sum()) / n
    base_share = float(base.n[_union(base, "path", sensitive)].sum()) / nb
    door = max(sensitive, key=lambda r: int(g.n[g.condition("path", r)].sum()), default="") if share else ""
    # Static assets are checked across everything that client does, without filtering by path or method.
    # With the group already filtered by path, the signal would always fire.
    identity = {c: v for c, v in focus.items() if c not in ("path", "method")}
    who = win.filter_(win.mask(identity))
    est = who.static_hits.sum() / who.total
    base_est = base.static_hits.sum() / nb
    signals = {
        "errors": bool(p4 > max(0.25, 4 * b4)),
        "many_paths": bool(n >= 100 and paths / n > 0.5),
        "probing": bool(ps > max(0.05, 4 * bs)),
        "sensitive_path": bool(door and share > 0.8 and cohen_h(share, base_share) > 1.2),
        "no_static_assets": bool(identity and who.total >= 100 and base_est >= 0.10 and est < 0.02),
    }
    measures: dict[str, Any] = {
        "requests": n, "clients": clients, "top_client_pct": round(100 * largest / n, 1), "distinct_paths": paths,
        "pct_4xx": round(100 * float(p4), 1), "pct_probing": round(100 * float(ps), 1),
        "pct_static": round(100 * float(est), 1),
    }  # fmt: skip
    if signals["sensitive_path"]:
        measures["sensitive_path"] = door
    return signals, measures


def _origin(win: Traffic) -> dict[str, Any]:
    """5xx responses in the window. It is a website failure, not an attack signal: it does not count towards the decision."""
    if win.status is None or not win.total:
        return {}
    return {"pct_5xx": round(100 * float(win.n[win.status >= 500].sum()) / win.total, 1)}


def _candidates(
    win: Traffic,
    base: Traffic,
    shift_list: list[Shift],
    protected: list[Traffic],
    aj: Thresholds,
    field_names: tuple[str, ...],
    total: float,
) -> list[_Candidate]:
    values: dict[str, list[str | int]] = {c: [] for c in field_names}
    for s in shift_list:
        if len(values[s.field]) < 4:
            values[s.field].append(s.value)
    for field_name in field_names:  # the dominant value lets a rule be refined even if it has not shifted
        share_map = _shares(win, field_name)
        if share_map:
            top = max(sorted(share_map), key=lambda v: share_map[v])
            if top not in values[field_name]:
                values[field_name].append(top)
    jumping = {(s.field, s.value) for s in shift_list}
    nv, nb = win.total, base.total
    out = []
    for size in range(1, len(field_names) + 1):
        for picked in itertools.combinations(field_names, size):
            for combo in itertools.product(*(values[c] for c in picked)):
                cond = dict(zip(picked, combo, strict=True))
                if jumping.isdisjoint(cond.items()):
                    continue
                mv = win.mask(cond)
                k = int(win.n[mv].sum())
                if k < aj.min_requests:
                    continue
                mb = base.mask(cond)
                kb, upper = _collateral(base, mb, aj)
                touches = any(bool(t.mask(cond).any()) for t in protected)
                excess = k - kb / nb * nv
                out.append(_Candidate(cond, k, excess, kb / nb, upper, touches))
    total = total or max((c.excess for c in out), default=0.0)
    for c in out:
        c.coverage = min(1.0, c.excess / total) if total > 0 else 0.0
    return out


def _collateral(base: Traffic, mask: np.ndarray, aj: Thresholds) -> tuple[int, float]:
    """Matching history requests and the upper bound of their proportion.

    Besides the whole history, each half is checked separately (even and odd days) and the worst of the three
    is reported. It checks that the rule holds in both halves; it is not an independent validation: both
    take part in choosing it. A half that could not get below the maximum even with no hits at all is not
    used: it would say nothing.
    """
    kb, nb = int(base.n[mask].sum()), base.total
    upper = wilson_upper(kb, nb)
    if base.n_even is not None:
        for weights in (base.n_even, base.n - base.n_even):
            n = int(weights.sum())
            if wilson_upper(0, n) <= aj.max_collateral:
                upper = max(upper, wilson_upper(int(weights[mask].sum()), n))
    return kb, upper


def _rule_set(
    win: Traffic, base: Traffic, cands: list[_Candidate], aj: Thresholds, total: float
) -> tuple[list[_Candidate], float]:
    """Up to ``max_rules`` candidates that together cover what none covers alone."""
    share_part = aj.min_coverage / aj.max_rules  # each one has to contribute something worth a rule
    chosen: list[_Candidate] = []
    union_v = np.zeros(len(win.n), dtype=bool)
    union_b = np.zeros(len(base.n), dtype=bool)
    covered = 0.0
    pending = [c for c in cands if c.coverage >= share_part]
    while pending and len(chosen) < aj.max_rules:
        best: tuple[tuple[float, float, int], _Candidate, float] | None = None
        for c in pending:
            mv, mb = union_v | win.mask(c.conditions), union_b | base.mask(c.conditions)
            kb, upper = _collateral(base, mb, aj)
            together = (float(win.n[mv].sum()) - kb / base.total * win.total) / total
            if together - covered < share_part or upper > aj.max_collateral:
                continue
            note = (round(together, 1), -c.collateral_upper, len(c.conditions))
            if best is None or note > best[0]:
                best = (note, c, together)
        if best is None:
            break
        _, c, covered = best
        chosen.append(c)
        union_v |= win.mask(c.conditions)
        union_b |= base.mask(c.conditions)
        pending.remove(c)
    return (chosen, min(1.0, covered)) if covered >= aj.min_coverage else ([], 0.0)


def analyze(
    window: Traffic,
    base: Traffic,
    *,
    allowed_conditions: Iterable[str] = FIELDS,
    sensitive: Iterable[str] = (),
    exceptions: Iterable[Rule] = (),
    thresholds: Thresholds | None = None,
    protected_window: Traffic | None = None,
    ignored: Iterable[str] = (),
) -> Result:
    """Decides on a window.

    ``allowed_conditions`` are the conditions the destination WAF expresses exactly. The rest
    serve to detect, but never go into the rule: that way it never needs trimming afterwards.
    ``protected_window`` is the unfiltered window, if ``window`` arrives already trimmed: whatever is excluded
    in it cannot be touched. ``ignored`` are fields whose history is not comparable.
    """
    aj = thresholds or Thresholds()
    supports, exc = set(allowed_conditions), list(exceptions)
    if base.total < aj.min_baseline:
        return Result(
            INSUFFICIENT_BASELINE, reason=msg("insufficient_baseline", total=base.total, minimum=aj.min_baseline)
        )
    field_names = tuple(c for c in FIELDS if c not in set(ignored))
    if "path" not in field_names:
        sensitive = ()
    protected: list[Traffic] = []
    suspicious = window
    if exc:
        everything = window if protected_window is None else protected_window
        for table, destination in ((everything, "window"), (base, "base")):
            out = np.zeros(len(table.n), dtype=bool)
            for r in exc:
                out |= table.mask(r)
            if out.any():
                # excluded traffic does not raise alerts, but it does count so that it is not touched
                protected.append(table.filter_(out))
            if destination == "window" and len(window.n):
                own_ones = np.zeros(len(window.n), dtype=bool)
                for r in exc:
                    own_ones |= window.mask(r)
                suspicious = window.filter_(~own_ones)
    if window.known is not None and window.known.any():
        # a known actor raises no alerts and no rule may touch it, same as an exception
        everything = window if protected_window is None else protected_window
        if everything.known is not None:
            protected.append(everything.filter_(everything.known == 1))
        if suspicious.known is not None:
            suspicious = suspicious.filter_(suspicious.known == 0)
    if suspicious.total < aj.min_requests:
        return Result(NO_ALERT, reason=msg("low_window_traffic"), measures=_origin(suspicious))
    win = suspicious.aggregate()
    shift_list = shifts(win, base, aj, field_names)
    total = total_excess(win, base, field_names) if shift_list else 0.0
    cands = _candidates(win, base, shift_list, protected, aj, field_names, total) if shift_list else []
    cands = [c for c in cands if c.excess > 0]
    if not cands:
        return Result(NO_ALERT, shifts=shift_list, measures=_origin(suspicious))
    total = total or max(c.excess for c in cands)
    focus = max(cands, key=lambda c: (c.excess / math.sqrt(c.matches), len(c.conditions)))
    signals, measures = _signals(suspicious, base, focus.conditions, sensitive)
    measures |= _origin(suspicious)
    res = Result(NOT_HOSTILE, shifts=shift_list, signals=signals, measures=measures, focus=Rule.of(focus.conditions))
    if sum(signals.values()) < aj.min_signals or not any(signals[k] for k in HOSTILE_SIGNALS):
        res.reason = msg("not_hostile")
        return res
    res.decision = ALERT_WITHOUT_RULE
    expressible = [c for c in cands if set(c.conditions) <= supports]
    harmless = sorted(
        (c for c in expressible if c.collateral_upper <= aj.max_collateral and not c.touches_exception),
        key=lambda c: str(c.conditions),  # stable tie-break
    )
    safe_ones = [c for c in harmless if c.coverage >= aj.min_coverage]
    if safe_ones:
        # at equal coverage, the one that touches history least and has most conditions
        chosen = [max(safe_ones, key=lambda c: (round(c.coverage, 1), -c.collateral_upper, len(c.conditions)))]
        combined = chosen[0].coverage
    else:
        chosen, combined = _rule_set(win, base, harmless, aj, total)
    if not chosen:
        res.reason = msg("no_safe_combination" if expressible else "waf_cannot_express")
        if measures["top_client_pct"] >= 90:
            res.reason = join(res.reason, msg("single_client_hint"))
        return res
    best, *rest = chosen
    res.decision, res.rule = ALERT_WITH_RULE, Rule.of(best.conditions)
    res.coverage, res.matches, res.combined_coverage = best.coverage, best.matches, combined
    res.collateral, res.collateral_upper = best.collateral, best.collateral_upper
    res.extra_rules = [
        PartialRule(Rule.of(c.conditions), c.coverage, c.matches, c.collateral, c.collateral_upper) for c in rest
    ]
    return res
