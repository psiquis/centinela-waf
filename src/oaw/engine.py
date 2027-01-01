"""Detection, rule building, replay against history and abstention.

No LLM takes part here. With the same data, the result is always the same.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

import numpy as np

from oaw.messages import join, msg
from oaw.model import FIELDS, Rule, Traffic
from oaw.networks import CRAWLER_ASNS, SHARED_EGRESS

NO_ALERT = "no_alert"
NOT_HOSTILE = "change_not_hostile"
ALERT_WITHOUT_RULE = "alert_without_rule"
ALERT_WITH_RULE = "alert_with_rule"
INSUFFICIENT_BASELINE = "insufficient_baseline"
VOLUME_ALERT = "volume_alert"  # far more traffic than usual: never carries a rule

# «many_paths» and «no_static_assets» only indicate automation: any API client meets
# them, a new version of your app too. At least one of these others is required.
HOSTILE_SIGNALS = ("errors", "probing", "sensitive_path")
_STATUS_SIGNALS = ("errors", "probing")  # need the response status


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
    max_visitor_assets: float = 0.10  # share of the static files a rule may match: whoever loads them is browsing
    shared_clients: int = 20  # addresses from which one network with a common browser is taken as shared
    holdout_days: int = 1  # most recent days of history kept apart to check the chosen rule on them. 0: not done
    max_novelty: float = 0.01  # a combination never seen is only believed where traffic never seen is this rare
    cluster_cap: float = 1.0  # how much of the clustering of requests in clients is taken off the history. 1: none
    min_observed: int = 5  # sampled input: requests really observed below which a scaled count says nothing
    few_clients: int = 5  # addresses at or below which a limit per address comes before a rule (or one with 90%)
    # groups that are asked how they behave, best first, until one behaves like an attack. 2 finds more attacks on
    # bursty sites and, on one of three seeds, nearly doubled the rules against new legitimate traffic: off (1)
    focus_groups: int = 1


MIN_ASSETS = 50  # static requests in a window below which they say nothing
# pieces of a User-Agent that a browser carries, and those that only tools carry
_BROWSER_TOKENS = frozenset(("Chrome/", "Safari/", "Firefox/", "Edg/", "OPR/", "CriOS/", "FxiOS/"))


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
    measurements: dict[str, Any] = field(default_factory=dict)
    rule: Rule | None = None
    coverage: float = 0.0
    matches: int = 0
    collateral: float = 0.0
    collateral_upper: float = 0.0
    reason: str = ""
    extra_rules: list[PartialRule] = field(default_factory=list)  # rules that complete the main one
    combined_coverage: float = 0.0
    focus: Rule | None = None  # the group the signals come from, even if there is no rule
    alternatives: list[Discarded] = field(default_factory=list)  # other combinations and why they are not the rule
    bound: dict[str, Any] = field(default_factory=dict)  # what the collateral bound of the rule was computed on
    network: dict[str, Any] = field(default_factory=dict)  # what the rule, or the group, does within its network
    recommendation: str = ""  # "rate_limit": almost everything comes from very few addresses, limit them first
    by_failures: bool = False  # ``coverage`` is the share of the 4xx in excess, not of the requests in excess
    options: list[Option] = field(default_factory=list)  # the rule and up to two others a person may prefer
    advice: dict[str, Any] = field(default_factory=dict)  # how far the evidence goes: level and the reasons for it


@dataclass(frozen=True)
class Option:
    """A rule a person may choose. Each one passed every check the proposed rule passed."""

    rule: Rule
    kind: str  # proposed, narrower (one more condition, less history matched) or wider (one fewer, more covered)
    coverage: float
    collateral: float
    collateral_upper: float
    network: dict[str, Any] = field(default_factory=dict)  # what this rule does within its network, its own figures


@dataclass(frozen=True)
class PartialRule:
    rule: Rule
    coverage: float
    matches: int
    collateral: float
    collateral_upper: float
    network: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Discarded:
    """A combination that was looked at. It is told to whoever explains the rule: no decision depends on it."""

    conditions: dict[str, str | int]
    reason: str  # too_much_collateral, low_coverage, not_expressible_in_waf, touches_known_traffic or a guard
    coverage: float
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
    by_failures: bool = False  # the coverage is the share of the 4xx in excess, not of the requests


@dataclass(frozen=True)
class _Scale:
    """What the coverage of a group is measured against.

    The excess in requests adds up every burst of an ordinary client from a rare network, so on long-tailed traffic
    an attack is a small part of it. A group that fails, that looks for paths the site does not have and that no
    single network sends is also measured against the 4xx in excess of the window: ordinary bursts hardly add to
    those. Groups from one network are left out on purpose: with them the rules against a new crawler or a new
    integration went from 3 to 18 in 150 windows. So are groups that fail without probing: a new version of your
    own app that loops on 401 fails like that.
    """

    total: float  # requests in excess in the window
    over: int  # requests of the window, known and excepted traffic included
    failing: float = 0.0  # 4xx in excess in the window; 0 if the logs carry no status
    fail_rate: float = 0.0  # share of 4xx in the history
    probe_rate: float = 0.0  # share of 4xx on paths the site does not have, in the history

    def of(self, win: Traffic, base: Traffic, mv: np.ndarray, mb: np.ndarray, kb: float) -> tuple[float, float, bool]:
        """Requests in excess of a group, the share of the attack it explains and whether that share is of the
        failures."""
        k = float(win.n[mv].sum())
        excess = k - kb / base.total * self.over
        coverage = min(1.0, excess / self.total) if self.total > 0 else 0.0
        if self.failing > 0 and k:
            failed = float(win.e4xx[mv].sum())
            probed = float(win.probing[mv].sum())
            if failed / k > max(0.25, 4 * self.fail_rate) and probed / k > max(0.05, 4 * self.probe_rate):
                spare = failed - float(base.e4xx[mb].sum()) / base.total * self.over
                found = min(1.0, spare / self.failing)
                if found > coverage and _several_networks(win, mv):
                    return excess, found, True
        return excess, coverage, False


def wilson_upper(k: float, n: float, z: float = 1.96) -> float:
    """Upper bound of the Wilson interval for k successes in n trials. Sampled counts arrive divided by their
    interval, so they need not be whole."""
    if n <= 0:
        return 1.0
    p = k / n
    center = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (center + margin) / (1 + z * z / n))


def cohen_h(p1: float, p0: float) -> float:
    """Effect size between two proportions."""
    return 2 * math.asin(math.sqrt(min(1.0, max(0.0, p1)))) - 2 * math.asin(math.sqrt(min(1.0, max(0.0, p0))))


def _shares(t: Traffic, field_name: str, weights: np.ndarray | None = None, over: int = 0) -> dict[str | int, float]:
    """Share of the traffic matching each value usable in a rule. ``over``, if given, is the total it is a
    share of: the window keeps counting known and excepted traffic even if no value comes from it."""
    total = over or int((t.n if weights is None else weights).sum())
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


def shifts(
    win: Traffic, base: Traffic, th: Thresholds, field_names: Iterable[str] = FIELDS, over: int = 0
) -> list[Shift]:
    """Values whose share clearly rises against the week, against the same time of day and, if there is
    enough history, against the same weekday."""
    weights = [p for p in (base.n_hour, base.n_weekday) if p is not None and int(p.sum()) >= 2_000]
    out = []
    for field_name in field_names:
        shares_now = _shares(win, field_name, over=over)
        before_ts = [_shares(base, field_name), *(_shares(base, field_name, p) for p in weights)]
        for value in sorted(shares_now):
            now = shares_now[value]
            if now < th.min_share:
                continue
            before = max(d.get(value, 0.0) for d in before_ts)
            effect = cohen_h(now, before)
            if effect >= th.min_effect:
                out.append(Shift(field_name, value, before, now, effect))
    return sorted(out, key=lambda s: (-s.effect, s.field, str(s.value)))


def total_excess(win: Traffic, base: Traffic, field_names: Iterable[str] = FIELDS, over: int = 0) -> float:
    """Requests in the window in excess of what history would predict.

    Each field splits the window into values that do not overlap; for each one, whatever exceeds the noise
    (twice the square root of the expected) is added up, and the field that explains most counts. That way
    three different attackers add up even if no rule covers them all at once.
    """
    nv, nb = over or win.total, base.total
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


def volume(now: int, previous_counts: Sequence[int], th: Thresholds) -> float | None:
    """By how much the volume has multiplied, if it is worth reporting; otherwise, None.

    ``previous_counts`` are the requests of the same-hour windows on earlier days. It fires when the median
    is multiplied, the absolute excess is large enough and it also goes beyond what had been seen at that
    hour (95th percentile). It says nothing about who is doing it: it never yields a rule.
    """
    if len(previous_counts) < MIN_VOLUME_WINDOWS:
        return None
    median_value, high = (float(x) for x in np.percentile(np.asarray(previous_counts), (50, 95)))
    factor = now / max(median_value, 1.0)
    if factor < th.volume_factor or now - median_value < th.min_volume_excess or now <= high:
        return None
    return round(factor, 1)


def volume_spike(
    window: Traffic,
    sensitive: Sequence[str],
    totals_list: Sequence[int],
    requests: Mapping[str, Sequence[int]],
    failures: Mapping[str, Sequence[int]],
    th: Thresholds,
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
        if factor := volume(now, previous_counts, th):
            median_value = int(np.median(np.asarray(previous_counts)))
            return {"path": path, "type": kind, "now": now, "median": median_value, "factor": factor}
    return None


def clustering(t: Traffic) -> float:
    """Requests really observed of the client of an average request of the window: the design effect of counting
    requests when it is clients that match a rule or do not (Kish 1965). 0 if most addresses are not known."""
    by_ip: dict[str, int] = {}
    if t.ip is not None:
        for ip, k in zip(t.ip.tolist(), t.n.tolist(), strict=True):
            if ip:
                by_ip[ip] = by_ip.get(ip, 0) + k
    if not by_ip or 2 * sum(by_ip.values()) < t.total:
        return 0.0
    sizes = np.array(list(by_ip.values()), dtype=float) / max(1.0, t.sample_interval)
    return max(1.0, float((sizes**2).sum() / sizes.sum()))


def _several_networks(t: Traffic, m: np.ndarray) -> bool:
    """No single network sends most of those requests. Requests whose network is not known (0) are not one."""
    m = m & (t.asn != 0)
    if not m.any():
        return False
    networks = np.bincount(np.unique(t.asn[m], return_inverse=True)[1], weights=t.n[m])
    return float(networks.max()) < 0.8 * float(networks.sum())


def _union(t: Traffic, field_name: str, values: Iterable[str | int]) -> np.ndarray:
    m = np.zeros(len(t.n), dtype=bool)
    for v in values:
        m |= t.condition(field_name, v)
    return m


def _by_address(t: Traffic) -> dict[str, int]:
    """Requests of each address. Empty if fewer than half the requests say theirs: without IPs there is no telling
    how many clients there are."""
    by_ip: dict[str, int] = {}
    if t.ip is not None:
        for ip, k in zip(t.ip.tolist(), t.n.tolist(), strict=True):
            if ip:
                by_ip[ip] = by_ip.get(ip, 0) + k
    return by_ip if 2 * sum(by_ip.values()) >= t.total else {}


def _concentrated(group: Traffic, th: Thresholds) -> bool:
    """Almost everything from very few addresses: a limit per address stops it and needs no description of it."""
    by_ip = _by_address(group)
    return bool(by_ip) and (len(by_ip) <= th.few_clients or max(by_ip.values()) >= 0.9 * group.total)


def _within_network(
    seen: Traffic, base: Traffic, conditions: Mapping[str, str | int], th: Thresholds
) -> dict[str, Any]:
    """What a rule does inside the network it comes from. The bound over the whole site is low for any network
    that sends little, however many of its users the rule would reach (31 Dec 2026: 0.06% of the site, half of what
    that network sent). Empty if no single network stands behind the rule."""
    asn = conditions.get("asn")
    if not asn:
        group = seen.filter_(seen.mask(conditions))
        networks = group.distribution("asn")
        asn = max(networks, key=lambda a: networks[a], default=0)
        if not asn or networks[asn] < 0.8 * group.total:
            return {}
    own = base.condition("asn", asn)
    requests = int(base.n[own].sum())
    out: dict[str, Any] = {"asn": int(asn), "history_requests": requests, "shared_egress": asn in SHARED_EGRESS}
    if requests:
        out["matched_pct"] = round(100 * float(base.n[own & base.mask(conditions)].sum()) / requests, 1)
        # a condition sets the traffic apart if little of what this network already did had it
        out["sets_apart"] = [
            name for name, value in conditions.items()
            if name != "asn" and float(base.n[own & base.condition(name, value)].sum()) <= 0.1 * requests
        ]  # fmt: skip
    return out


def _signals(
    win: Traffic, base: Traffic, focus: dict[str, str | int], sensitive: Iterable[str]
) -> tuple[dict[str, bool], dict[str, Any]]:
    """Behavior of the suspicious group. These are numbers, not text the attacker can write."""
    g = win.filter_(win.mask(focus))
    n, nb = g.total, base.total
    p4, b4 = g.e4xx.sum() / n, base.e4xx.sum() / nb
    ps, bs = g.probing.sum() / n, base.probing.sum() / nb
    paths = len(set(g.full_path.tolist())) if g.full_path is not None else 0
    by_ip = _by_address(g)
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
    measurements: dict[str, Any] = {
        "requests": n, "clients": clients, "top_client_pct": round(100 * largest / n, 1), "distinct_paths": paths,
        "pct_4xx": round(100 * float(p4), 1), "pct_probing": round(100 * float(ps), 1),
        "pct_static": round(100 * float(est), 1),
    }  # fmt: skip
    if signals["sensitive_path"]:
        measurements["sensitive_path"] = door
    return signals, measurements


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
    th: Thresholds,
    field_names: tuple[str, ...],
    scale: _Scale,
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
    out: list[tuple[_Candidate, np.ndarray, np.ndarray]] = []
    for size in range(1, len(field_names) + 1):
        for picked in itertools.combinations(field_names, size):
            for combo in itertools.product(*(values[c] for c in picked)):
                cond = dict(zip(picked, combo, strict=True))
                if jumping.isdisjoint(cond.items()):
                    continue
                mv = win.mask(cond)
                k = int(win.n[mv].sum())
                if k < th.min_requests or (win.sample_interval > 1 and k / win.sample_interval < th.min_observed):
                    continue
                mb = base.mask(cond)
                kb, upper = _collateral(base, mb, th)
                touches = any(bool(t.mask(cond).any()) for t in protected)
                out.append((_Candidate(cond, k, 0.0, kb / base.total, upper, touches), mv, mb))
    if scale.total <= 0:
        largest = max((c.matches - c.collateral * scale.over for c, _, _ in out), default=0.0)
        scale = replace(scale, total=largest)
    for c, mv, mb in out:
        c.excess, c.coverage, c.by_failures = scale.of(win, base, mv, mb, c.collateral * base.total)
    return [c for c, _, _ in out]


def _shrink(base: Traffic, th: Thresholds) -> float:
    """By how much the history is divided before bounding anything with it. A sample read 1 in 10 and scaled back up
    holds a tenth of the observations it seems to. Requests of one client match a rule all together or not at all,
    so they are worth fewer independent ones: that part is only taken off as far as ``cluster_cap`` allows."""
    return max(1.0, base.sample_interval) * max(1.0, min(base.clustering, th.cluster_cap))


def _held_out(base: Traffic, th: Thresholds) -> np.ndarray | None:
    """Requests of each row on the held-out days, if those days and the older ones can each say something alone: a
    part that could not get below the maximum even with no hits at all would reject or accept everything."""
    held = base.n_holdout
    if held is None or th.holdout_days < 1:
        return None
    recent, shrink = int(held.sum()), _shrink(base, th)
    if wilson_upper(0, min(recent, base.total - recent) / shrink) > th.max_collateral:
        return None
    return held


def _collateral(base: Traffic, mask: np.ndarray, th: Thresholds) -> tuple[int, float]:
    """Matching history requests and the upper bound of their proportion, on what was really observed.

    With held-out days, the bound that chooses the rule only looks at the older ones: the recent ones are for
    ``_confirmed``. Without them, the whole history and each half (even and odd days) are checked and the worst
    of the three is reported: that is no independent validation, both halves take part in choosing. A half that
    could not get below the maximum even with no hits at all is not used: it would say nothing.
    """
    kb, nb, shrink = int(base.n[mask].sum()), base.total, _shrink(base, th)
    held = _held_out(base, th)
    if held is not None:
        older = base.n - held
        return kb, wilson_upper(int(older[mask].sum()) / shrink, int(older.sum()) / shrink)
    upper = wilson_upper(kb / shrink, nb / shrink)
    if base.n_even is not None:
        for weights in (base.n_even, base.n - base.n_even):
            n = int(weights.sum()) / shrink
            if wilson_upper(0, n) <= th.max_collateral:
                upper = max(upper, wilson_upper(int(weights[mask].sum()) / shrink, n))
    return kb, upper


def _confirmed(base: Traffic, mask: np.ndarray, th: Thresholds) -> tuple[int, int, float] | None:
    """Matches, requests and bound of a rule on the held-out days, which took no part in choosing it."""
    held = _held_out(base, th)
    if held is None:
        return None
    k, n, shrink = int(held[mask].sum()), int(held.sum()), _shrink(base, th)
    return k, n, wilson_upper(k / shrink, n / shrink)


def _novelty(base: Traffic, field_names: tuple[str, ...], th: Thresholds) -> float | None:
    """Share of the held-out requests whose values for those fields had not appeared on the older days.

    It is how ordinary it is, on this site, for legitimate traffic to arrive with something never seen: the
    missing mass of Good (1953), measured on the days kept apart. None if there are no such days."""
    held = _held_out(base, th)
    if held is None:
        return None
    codes = np.zeros(len(base.n), dtype=np.int64)
    for name in field_names:
        col = getattr(base, name)
        _, inverse = np.unique(col if col.dtype != object else col.astype(str), return_inverse=True)
        _, codes = np.unique(codes * (int(inverse.max()) + 1) + inverse, return_inverse=True)
    older = np.bincount(codes, weights=base.n - held)
    recent = np.bincount(codes, weights=held)
    return float(recent[older == 0].sum() / recent.sum())


def _rule_set(
    win: Traffic, base: Traffic, cands: list[_Candidate], th: Thresholds, scale: _Scale
) -> tuple[list[_Candidate], float]:
    """Up to ``max_rules`` candidates that together cover what none covers alone."""
    share_part = th.min_coverage / th.max_rules  # each one has to contribute something worth a rule
    scale = replace(scale, failing=0.0)  # a set is measured on requests only: its union always spans several networks
    chosen: list[_Candidate] = []
    union_v = np.zeros(len(win.n), dtype=bool)
    union_b = np.zeros(len(base.n), dtype=bool)
    covered = 0.0
    pending = [c for c in cands if c.coverage >= share_part]
    while pending and len(chosen) < th.max_rules:
        best: tuple[tuple[float, float, int], _Candidate, float] | None = None
        for c in pending:
            mv, mb = union_v | win.mask(c.conditions), union_b | base.mask(c.conditions)
            kb, upper = _collateral(base, mb, th)
            together = scale.of(win, base, mv, mb, kb)[1]
            if together - covered < share_part or upper > th.max_collateral:
                continue
            note = (round(together, 1), -c.collateral_upper, -len(c.conditions))
            if best is None or note > best[0]:
                best = (note, c, together)
        if best is None:
            break
        _, c, covered = best
        chosen.append(c)
        union_v |= win.mask(c.conditions)
        union_b |= base.mask(c.conditions)
        pending.remove(c)
    return (chosen, min(1.0, covered)) if covered >= th.min_coverage else ([], 0.0)


def _guard(seen: Traffic, base: Traffic, conditions: Mapping[str, str | int], th: Thresholds, crawlers: bool) -> str:
    """Why a combination must not become a rule although history says it is harmless: a fingerprint or a
    network never seen before has no history to speak for it. Empty if there is no reason.

    ``seen`` is the window without known or excepted traffic, with its addresses.
    """
    m = seen.mask(conditions)
    requests = int(seen.n[m].sum())
    if not requests:
        return ""
    # whoever loads the static files of the site is browsing it: scripts hardly ever do
    identity = {k: v for k, v in conditions.items() if k not in ("path", "method")}
    assets = int(seen.static_hits.sum())
    if assets >= MIN_ASSETS:
        who = seen.mask(identity) if identity else m
        if int(seen.static_hits[who].sum()) > th.max_visitor_assets * assets:
            return "rule_hits_visitors"
    group = seen.filter_(m)
    if crawlers and 2 * int(group.n[np.isin(group.asn, list(CRAWLER_ASNS))].sum()) > requests:
        return "crawler_network"
    return "shared_network" if _shared(group, base, th) else ""


def _shared(group: Traffic, base: Traffic, th: Thresholds) -> bool:
    """One network, many addresses and an ordinary browser: an office or a mobile operator behind one exit."""
    networks = group.distribution("asn")
    asn = max(networks, key=lambda a: networks[a])
    if not asn or networks[asn] < 0.8 * group.total or group.ip is None:
        return False
    if len({x for x in group.ip.tolist() if x}) < th.shared_clients:
        return False
    fingerprints = group.distribution("ja4")
    ja4 = max(fingerprints, key=lambda v: fingerprints[v])
    if ja4:
        usual = int(base.n[base.condition("ja4", ja4)].sum())
        return usual >= th.min_share * base.total
    tokens = _shares(group, "ua")
    browser = sum(tokens.get(t, 0) for t in _BROWSER_TOKENS)
    return browser > 0 and all(t in _BROWSER_TOKENS for t, share in tokens.items() if share >= 0.5)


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
    protect_crawlers: bool = True,
    accepts: Callable[[str, str | int], bool] | None = None,
    waf_conditions: Iterable[str] | None = None,
    without_status: bool = False,
    gate: bool = True,
) -> Result:
    """Decides on a window.

    ``allowed_conditions`` are the conditions the destination WAF expresses exactly. The rest
    serve to detect, but never go into the rule: that way it never needs trimming afterwards.
    ``protected_window`` is the unfiltered window, if ``window`` arrives already trimmed: whatever is excluded
    in it cannot be touched. ``ignored`` are fields whose history is not comparable. ``accepts`` says which values
    of those conditions the WAF expresses, when it does not express all of them. ``without_status``: the logs
    carry no response status, so the signals and figures that need it are not computed at all. ``waf_conditions``
    are those the product itself expresses, to tell its limits apart from what was left out by configuration.
    ``gate`` is False only in the evaluation, to measure what the collateral bound lets through by itself when
    the behaviour of the group is not asked about.
    """
    th = thresholds or Thresholds()
    supports, exc = set(allowed_conditions), list(exceptions)
    # a count scaled back up from a sample also needs a few requests that were really seen
    interval = max(1.0, window.sample_interval)
    if base.total / max(1.0, base.sample_interval) < th.min_baseline:
        return Result(
            INSUFFICIENT_BASELINE, reason=msg("insufficient_baseline", total=base.total, minimum=th.min_baseline)
        )
    field_names = tuple(c for c in FIELDS if c not in set(ignored))
    if "path" not in field_names:
        sensitive = ()
    everything = window if protected_window is None else protected_window
    # Known and excepted traffic raises no alert and no rule may touch it, but it stays in the totals on
    # both sides: taking it out of the window and leaving it in the history would shift every other share.
    visible = np.ones(len(window.n), dtype=bool)
    protected: list[Traffic] = []
    for r in exc:
        visible &= ~window.mask(r)
        for table in (everything, base):
            out = table.mask(r)
            if out.any():
                protected.append(table.filter_(out))
    if window.known is not None:
        visible &= window.known == 0
        if everything.known is not None and everything.known.any():
            protected.append(everything.filter_(everything.known == 1))
    suspicious = window if visible.all() else window.filter_(visible)
    over = window.total
    if suspicious.total < th.min_requests or (interval > 1 and suspicious.total / interval < th.min_observed):
        origin = {} if without_status else _origin(suspicious)
        return Result(NO_ALERT, reason=msg("low_window_traffic"), measurements=origin)
    win = suspicious.aggregate()
    shift_list = shifts(win, base, th, field_names, over)
    total = total_excess(win, base, field_names, over) if shift_list else 0.0
    fail_rate = float(base.e4xx.sum()) / base.total
    failing = 0.0 if without_status else max(0.0, float(win.e4xx.sum()) - fail_rate * over)
    scale = _Scale(total, over, failing, fail_rate, float(base.probing.sum()) / base.total)
    cands = _candidates(win, base, shift_list, protected, th, field_names, scale) if shift_list else []
    cands = [c for c in cands if c.excess > 0]
    if not cands:
        origin = {} if without_status else _origin(suspicious)
        return Result(NO_ALERT, shifts=shift_list, measurements=origin)
    scale = replace(scale, total=total or max(c.excess for c in cands))

    def behaviour(c: _Candidate) -> tuple[dict[str, bool], dict[str, Any]]:
        signals, measurements = _signals(suspicious, base, c.conditions, sensitive)
        if without_status:
            signals = {k: v for k, v in signals.items() if k not in _STATUS_SIGNALS}
            measurements = {k: v for k, v in measurements.items() if k not in ("pct_4xx", "pct_probing")}
        else:
            measurements |= _origin(suspicious)
        return signals, measurements

    def hostile(signals: Mapping[str, bool]) -> bool:
        return sum(signals.values()) >= th.min_signals and any(signals.get(k) for k in HOSTILE_SIGNALS)

    ranked = sorted(cands, key=lambda c: (c.excess / math.sqrt(c.matches), len(c.conditions)), reverse=True)
    focus = ranked[0]
    signals, measurements = behaviour(focus)
    asked = [win.mask(focus.conditions)]
    for c in ranked[1:]:
        if hostile(signals) or len(asked) >= th.focus_groups:
            break
        m = win.mask(c.conditions)
        if any(2 * int(win.n[m & a].sum()) > int(win.n[m].sum()) for a in asked):
            continue  # mostly the same requests as a group already asked about
        asked.append(m)
        theirs = behaviour(c)
        if hostile(theirs[0]):
            focus, (signals, measurements) = c, theirs
    measurements["share_pct"] = round(100 * focus.matches / over, 1)
    res = Result(
        NOT_HOSTILE, shifts=shift_list, signals=signals, measurements=measurements, focus=Rule.of(focus.conditions)
    )
    if gate and not hostile(signals):
        res.reason = msg("not_hostile")
        return res
    res.decision = ALERT_WITHOUT_RULE
    expressible = [
        c for c in cands
        if set(c.conditions) <= supports and (accepts is None or all(accepts(*x) for x in c.conditions.items()))
    ]  # fmt: skip
    harmless = sorted(
        (c for c in expressible if c.collateral_upper <= th.max_collateral and not c.touches_exception),
        key=lambda c: str(c.conditions),  # stable tie-break
    )
    guards: dict[str, str] = {}
    novelty: dict[tuple[str, ...], float | None] = {}

    def unheard(conditions: dict[str, str | int]) -> str:
        """A combination never seen says little where traffic never seen in those fields comes every day."""
        if base.n[base.mask(conditions)].any():
            return ""
        key = tuple(conditions)
        if key not in novelty:
            novelty[key] = _novelty(base, key, th)
        found = novelty[key]
        return "no_history_common" if found is not None and found > th.max_novelty else ""

    def guard(conditions: dict[str, str | int]) -> str:
        key = str(conditions)
        if key not in guards:
            guards[key] = _guard(suspicious, base, conditions, th, protect_crawlers) or unheard(conditions)
        return guards[key]

    vetoed = sorted(
        (c for c in harmless if c.coverage >= th.min_coverage and guard(c.conditions)), key=lambda c: -c.coverage
    )
    harmless = [c for c in harmless if not guard(c.conditions)]
    safe_ones = [c for c in harmless if c.coverage >= th.min_coverage]
    if safe_ones:
        # at equal coverage: the one that touches history least, names who it is and adds nothing else
        chosen = [
            max(
                safe_ones,
                key=lambda c: (
                    round(c.coverage, 1), -c.collateral_upper, len({"ja4", "asn"} & set(c.conditions)),
                    -len(c.conditions),
                ),
            )
        ]  # fmt: skip
        chosen = [_shortest(win, base, chosen[0], protected, th, scale, guard)]
        combined = chosen[0].coverage
    else:
        chosen, combined = _rule_set(win, base, harmless, th, scale)
        chosen = [_shortest(win, base, c, protected, th, scale, guard) for c in chosen]
    # the days kept apart took no part in choosing: the rule has to hold on them too, and it is asked only once
    checks = [_confirmed(base, base.mask(c.conditions), th) for c in chosen]
    withdrawn = ""
    if any(v is not None and v[2] > th.max_collateral for v in checks):
        chosen, withdrawn = [], "not_confirmed_recent_days"
    elif chosen and _update_like(suspicious, base, chosen[0], signals):
        chosen, withdrawn = [], "new_client_version"
    res.alternatives = _discarded(cands, supports, chosen, guards, th)
    named = chosen[0].conditions if chosen else focus.conditions
    if _concentrated(suspicious.filter_(suspicious.mask(named)), th):
        res.recommendation = "rate_limit"
    network = _within_network(suspicious, base, named, th)
    if network and (chosen or network["shared_egress"]):
        res.network = network
    if not chosen:
        if withdrawn:
            res.reason = msg(withdrawn)
        elif vetoed:
            res.reason = msg(guard(vetoed[0].conditions))
        elif needed := _beyond_the_waf(cands, waf_conditions, accepts, th, guard):
            res.reason = msg("waf_cannot_express_condition", condition=needed)
        else:
            res.reason = msg("no_safe_combination" if expressible else "waf_cannot_express")
        if measurements["top_client_pct"] >= 90:
            res.reason = join(res.reason, msg("single_client_hint"))
        elif res.recommendation:
            res.reason = join(res.reason, msg("few_clients_hint"))
        return res
    best, *rest = chosen
    res.decision, res.rule = ALERT_WITH_RULE, Rule.of(best.conditions)
    res.coverage, res.matches, res.combined_coverage = best.coverage, best.matches, combined
    recent = checks[0]
    res.collateral, res.collateral_upper = best.collateral, max(best.collateral_upper, recent[2] if recent else 0.0)
    matches = int(base.n[base.mask(best.conditions)].sum())
    res.bound = {
        "history_matches": matches, "history_requests": base.total, "no_history": matches == 0,
        "sample_interval": round(max(1.0, base.sample_interval), 1),
    }  # fmt: skip
    if recent:
        res.bound |= {"recent_days": th.holdout_days, "recent_matches": recent[0], "recent_requests": recent[1]}
    if (found := novelty.get(tuple(best.conditions))) is not None:
        res.bound["novelty_pct"] = round(100 * found, 2)
    res.extra_rules = [
        PartialRule(
            Rule.of(c.conditions), c.coverage, c.matches, c.collateral, c.collateral_upper,
            _within_network(suspicious, base, c.conditions, th),
        )
        for c in rest
    ]  # fmt: skip
    res.by_failures = best.by_failures
    res.options = [Option(res.rule, "proposed", best.coverage, best.collateral, res.collateral_upper, network)]
    if not rest:  # a set is proposed whole: its rules are not swapped one by one
        for kind, c in _other_options(best, harmless, th):
            check = _confirmed(base, base.mask(c.conditions), th)
            if (check and check[2] > th.max_collateral) or _update_like(suspicious, base, c, signals):
                continue
            upper = max(c.collateral_upper, check[2] if check else 0.0)
            own = _within_network(suspicious, base, c.conditions, th)
            res.options.append(Option(Rule.of(c.conditions), kind, c.coverage, c.collateral, upper, own))
    spread = _several_networks(suspicious, suspicious.mask(best.conditions))
    res.advice = advise(res, th, sampled=interval > 1 or base.sample_interval > 1, several_networks=spread)
    return res


def _other_options(best: _Candidate, passed: list[_Candidate], th: Thresholds) -> list[tuple[str, _Candidate]]:
    """The best rule with more conditions than the proposed one, and the best with fewer, among those that passed
    the bound and the guards and still explain enough alone. Narrower: it must match less of the history. Wider:
    it must cover clearly more."""
    rule = set(best.conditions.items())
    # only those measured as the proposed one: a share of the errors and one of the requests do not compare
    enough = [c for c in passed if c.coverage >= th.min_coverage and c.by_failures == best.by_failures]
    narrower = [c for c in enough if rule < set(c.conditions.items()) and c.collateral < best.collateral]
    wider = [c for c in enough if set(c.conditions.items()) < rule and c.coverage >= best.coverage + 0.05]
    out: list[tuple[str, _Candidate]] = []
    if narrower:
        out.append(("narrower", min(narrower, key=lambda c: (c.collateral, -c.coverage, str(c.conditions)))))
    if wider:
        out.append(("wider", max(wider, key=lambda c: (c.coverage, -c.collateral_upper, str(c.conditions)))))
    return out


LEVELS = ("observe", "challenge", "block")


def advise(res: Result, th: Thresholds, *, sampled: bool, several_networks: bool) -> dict[str, Any]:
    """How far the evidence for the rule goes. ``observe``: watch it in log mode. ``challenge``: a check a person
    passes. ``block``: the strongest case the engine knows. The reasons are closed codes: those that hold the level
    down or, for ``block``, those that support it. It is advice on the action, never an approval.

    Every limit below is there for a rule that did harm in ``oaw evaluate --realistic`` or on 31 Dec 2026; how the
    levels came out is in docs/testing-and-limits.md.
    """
    signals, m, network = res.signals, res.measurements, res.network
    low: list[str] = []  # reasons to go no further than watching
    if not (signals.get("probing") or signals.get("sensitive_path")):
        low.append("only_errors")  # failing alone is also what your own app or an integration does when it breaks
    if network.get("shared_egress"):
        low.append("shared_egress")
    mid: list[str] = []  # reasons to go no further than a challenge
    if res.recommendation == "rate_limit":
        mid.append("few_addresses")
    if res.bound.get("no_history") and not several_networks:
        mid.append("new_single_network")  # nothing in the history speaks for or against a network never seen
    if network.get("matched_pct", 0) >= 50 and not network.get("sets_apart"):
        mid.append("wide_in_network")
    if sampled:
        mid.append("sampled_input")
    if sum(bool(v) for v in signals.values()) < 3 or max(m.get("pct_4xx", 0), m.get("pct_probing", 0)) < 50:
        mid.append("weak_signals")
    if res.extra_rules:
        mid.append("rule_set")
    if low:
        return {"level": "observe", "reasons": low + mid}
    if mid:
        return {"level": "challenge", "reasons": mid}
    strong = [k for k in ("probing", "sensitive_path") if signals.get(k)]
    strong.append("many_networks" if several_networks else "rare_in_history")
    return {"level": "block", "reasons": strong}


def _update_like(seen: Traffic, base: Traffic, c: _Candidate, signals: Mapping[str, bool]) -> bool:
    """A client never seen, at least half of it on the networks of every day, that fails but neither looks for what is not there nor
    insists on a sensitive path. A new version of an app or of a browser looks exactly like that, and the history
    cannot tell them apart: it has seen neither."""
    if c.collateral > 0 or "asn" in c.conditions or signals.get("probing") or signals.get("sensitive_path"):
        return False
    group, usual = seen.filter_(seen.mask(c.conditions)), base.distribution("asn")
    return sum(k for asn, k in group.distribution("asn").items() if asn and usual.get(asn)) >= 0.5 * group.total


def _beyond_the_waf(
    cands: list[_Candidate],
    waf_conditions: Iterable[str] | None,
    accepts: Callable[[str, str | int], bool] | None,
    th: Thresholds,
    guard: Callable[[dict[str, str | int]], str],
) -> str:
    """What the best combination that would have made a rule needs and the WAF cannot write. Empty if none."""
    if waf_conditions is None:
        return ""
    can = set(waf_conditions)
    found: list[tuple[int, float, str, list[str]]] = []
    for c in cands:
        lacks = [k for k, v in c.conditions.items() if k not in can or (accepts is not None and not accepts(k, v))]
        if not lacks or c.coverage < th.min_coverage or c.collateral_upper > th.max_collateral or c.touches_exception:
            continue
        if not guard(c.conditions):
            found.append((len(lacks), -c.coverage, str(c.conditions), sorted(lacks, key=FIELDS.index)))
    if not found:
        return ""
    names = [msg(f"condition_{k}") for k in min(found)[3]]
    text = names[0]
    for other in names[1:]:
        text = msg("conditions_and", first=text, second=other)
    return text


def _discarded(
    cands: list[_Candidate], supports: set[str], chosen: list[_Candidate], guards: Mapping[str, str], th: Thresholds
) -> list[Discarded]:
    """The best combination discarded for each reason, up to three. If there is a rule, first those that say
    less than it: they show what each condition is there for."""
    rule = set(chosen[0].conditions.items()) if chosen else set()
    best: dict[str, tuple[tuple[bool, float, int, str], Discarded]] = {}
    for c in cands:
        enough = c.coverage >= th.min_coverage
        if not set(c.conditions) <= supports:
            reason = "not_expressible_in_waf" if enough and c.collateral_upper <= th.max_collateral else ""
        elif c.collateral_upper > th.max_collateral:
            reason = "too_much_collateral" if enough else ""
        elif c.touches_exception:
            reason = "touches_known_traffic" if enough else ""
        elif not enough:
            reason = "low_coverage"
        else:
            reason = guards.get(str(c.conditions), "")
        if not reason:
            continue
        narrower = bool(rule) and set(c.conditions.items()) < rule
        note = (narrower, round(c.coverage, 2), -len(c.conditions), str(c.conditions))
        if reason not in best or note > best[reason][0]:
            best[reason] = note, Discarded(c.conditions, reason, c.coverage, c.collateral_upper)
    order = ("too_much_collateral", "not_expressible_in_waf", "touches_known_traffic")
    found = sorted(best, key=lambda k: (order.index(k) if k in order else len(order), k == "low_coverage", k))
    return [best[k][1] for k in found[:3]]


def _shortest(
    win: Traffic,
    base: Traffic,
    chosen: _Candidate,
    protected: list[Traffic],
    th: Thresholds,
    scale: _Scale,
    guard: Callable[[dict[str, str | int]], str],
) -> _Candidate:
    """Drops the browser name, the method or the path when the fingerprint or the network already says who it
    is and the condition keeps nothing of the history out."""
    for name in ("ua", "method", "path"):
        conditions = {k: v for k, v in chosen.conditions.items() if k != name}
        if name not in chosen.conditions or not {"ja4", "asn"} & set(conditions):
            continue
        matching = base.mask(conditions)
        kb, upper = _collateral(base, matching, th)
        if upper > chosen.collateral_upper + 1e-12 or guard(conditions):
            continue
        if any(bool(t.mask(conditions).any()) for t in protected):
            continue
        seen = win.mask(conditions)
        matches = int(win.n[seen].sum())
        excess, coverage, by_failures = scale.of(win, base, seen, matching, kb)
        chosen = _Candidate(conditions, matches, excess, kb / base.total, upper, False, coverage, by_failures)
    return chosen
