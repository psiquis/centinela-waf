"""Long-tailed, bursty, seasonal traffic and the scenarios measured on it: ``oaw evaluate --realistic``.

The simple simulator has 4 fingerprints, 5 networks and independent requests, so it cannot show what clustering,
a long tail of networks or sampling do to the engine. This one has thousands of networks with Zipf weights, tens of
JA4 values, client sessions of very unequal size, a daily and a weekly cycle, background scanners, and sampled
input as Cloudflare analytics delivers it. Damage is measured on the legitimate traffic of the NEXT WEEK, which
drifts and in which the new legitimate clients are still there.

It is an assumption of what "realistic" means, written by whoever wrote the engine: not data.
"""

from __future__ import annotations

import math
import zlib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import numpy as np

from oaw.engine import ALERT_WITH_RULE, ALERT_WITHOUT_RULE, LEVELS, Result, Thresholds, analyze, volume_spike
from oaw.model import Rule, Traffic
from oaw.waf import CONDITIONS, REGISTRY

WEEK, DAY_WINDOWS = 1008, 144  # ten-minute windows
SENSITIVE = ["/login"]
# (method, path group, static file). The empty group is whatever starts with none of the configured prefixes
CELLS = (
    ("GET", "/product/", 0), ("GET", "/category/", 0), ("GET", "/static/", 1), ("GET", "/api/", 0),
    ("GET", "/docs/", 0), ("GET", "/login", 0), ("GET", "", 0), ("POST", "/api/", 0), ("POST", "/login", 0),
    ("POST", "", 0),
)  # fmt: skip
NC = len(CELLS)
_METHOD = np.array([c[0] for c in CELLS], dtype=object)
_PATH = np.array([c[1] for c in CELLS], dtype=object)
_STATIC = np.array([c[2] for c in CELLS], dtype=np.int64)
_UNKNOWN = np.array([c[1] == "" for c in CELLS])
WEB, APP, TOOL, SCAN = range(4)  # kinds of client
LEGIT, NOISE, ATTACK, NEWCOMER = range(4)  # labels: visitors, background scanners, the attack, new legitimate traffic


def _p(*weights: float) -> np.ndarray:
    a = np.array(weights, dtype=float)
    return np.asarray(a / a.sum())


# what each kind of client asks for, how often it gets a 4xx there and how many of its requests go to a new path
_CELL_P = (
    _p(0.20, 0.12, 0.38, 0.08, 0.05, 0.02, 0.08, 0.04, 0.03, 0.0),
    _p(0, 0, 0, 0.70, 0, 0, 0, 0.20, 0.10, 0),
    _p(0, 0, 0, 0.30, 0.20, 0, 0.50, 0, 0, 0),
    _p(0, 0, 0, 0.05, 0, 0.05, 0.80, 0, 0.10, 0),
)
_ERR_P = (
    np.array((0.03, 0.03, 0.01, 0.03, 0.03, 0.02, 0.06, 0.03, 0.15, 0.03)),
    np.array((0.03,) * 7 + (0.03, 0.08, 0.03)),
    np.full(NC, 0.03),
    np.array((0.5, 0.5, 0.5, 0.5, 0.5, 0.3, 0.85, 0.5, 0.9, 0.85)),
)
_DIVERSITY = (0.3, 0.2, 0.05, 0.95)
_PROBE_P = _p(0, 0, 0, 0.12, 0, 0.08, 0.80, 0, 0, 0)  # an attacker looking for what is not there
# family: (User-Agent group as the normalizer writes it, JA4 values, share of the sessions, kind)
_FAMILIES = (
    ("|Chrome/|Safari/|", 12, 0.46, WEB), ("|Safari/|", 10, 0.20, WEB), ("|Firefox/|", 6, 0.06, WEB),
    ("|Chrome/|Safari/|Edg/|", 6, 0.07, WEB), ("|okhttp/|", 5, 0.08, APP),
    ("|curl/|", 3, 0.006, TOOL), ("|python-requests/|", 4, 0.012, TOOL), ("|Go-http-client/|", 3, 0.006, TOOL),
    ("", 4, 0.012, TOOL),
    ("|curl/|", 2, 0.004, SCAN), ("|python-requests/|", 3, 0.008, SCAN), ("|Go-http-client/|", 3, 0.006, SCAN),
    ("", 3, 0.008, SCAN), ("|Chrome/|Safari/|", 4, 0.010, SCAN),
)  # fmt: skip
JA4S: list[str] = []
_UA: list[str] = []
_FAMILY_OF: list[int] = []
for _f, (_ua, _values, _, _) in enumerate(_FAMILIES):
    for _v in range(_values):
        JA4S.append(f"t13d{10 + _f:02d}{10 + _v:02d}h2_{_f:012x}_{_v:012x}")
        _UA.append(_ua)
        _FAMILY_OF.append(_f)


def _extra(ua: str) -> int:
    JA4S.append(f"t13d99{len(JA4S):02d}h2_{len(JA4S):012x}_{'9' * 12}")
    _UA.append(ua)
    return len(JA4S) - 1


# fingerprints nobody has seen: of the attacker, and of each piece of new legitimate traffic
NOVEL, NEW_APP, B2B = _extra("|Chrome/|Safari/|"), _extra("|okhttp/|"), _extra("|Java/|")
DAST, CRAWLER, IN_APP = _extra("|python-requests/|"), _extra(""), _extra("|Chrome/|Safari/|")
NEW_BROWSER, NIGHTLY = _extra("|Chrome/|Safari/|"), _extra("|curl/|")
_CHURN = [_extra(_FAMILIES[f][0]) for f in (0, 1, 2)]  # the small fingerprint changes every week brings
_BLANK: dict[str, int] = {}  # logs without JA4: one empty fingerprint per User-Agent group
for _ua in sorted(set(_UA)):
    JA4S.append("")
    _UA.append(_ua)
    _BLANK[_ua] = len(JA4S) - 1
_JA4_ARR, _UA_ARR = np.array(JA4S, dtype=object), np.array(_UA, dtype=object)
_NO_JA4 = np.array([_BLANK[u] for u in _UA])
_FAMILY_ARR = np.array(_FAMILY_OF + [-1] * (len(JA4S) - len(_FAMILY_OF)))
N_ACCESS, N_HOSTING = 3000, 40
_ACCESS = 200_000 + 3 * np.arange(N_ACCESS)  # where people connect from
_HOSTING = 396_000 + 7 * np.arange(N_HOSTING)  # where machines run
_ZIPF_ACCESS = _p(*(1 / np.arange(1, N_ACCESS + 1)))
_ZIPF_HOSTING = _p(*(1 / np.arange(1, N_HOSTING + 1)))
EGRESS = 13335  # a shared exit (WARP, iCloud Private Relay): 0.05% of the visitors arrive through it
NEW_CLOUD, NEW_DAST, NEW_CRAWLER = 394_161, 394_163, 394_167


@dataclass(frozen=True)
class Site:
    sessions: int  # client sessions in an average window
    sigma: float  # how unequal their sizes are (log-normal, 13 requests on average)


SITES = {"blog": Site(25, 1.5), "shop": Site(150, 1.0)}


@dataclass
class Sessions:
    """One row per client session. ``counts`` and ``err`` are requests and 4xx for each cell."""

    t: np.ndarray  # window within the week
    ja: np.ndarray
    asn: np.ndarray
    kind: np.ndarray
    label: np.ndarray
    counts: np.ndarray
    err: np.ndarray

    def __len__(self) -> int:
        return len(self.t)

    @property
    def total(self) -> int:
        return int(self.counts.sum())

    def pick(self, m: np.ndarray) -> Sessions:
        return Sessions(self.t[m], self.ja[m], self.asn[m], self.kind[m], self.label[m], self.counts[m], self.err[m])


def join_(*parts: Sessions) -> Sessions:
    names = ("t", "ja", "asn", "kind", "label", "counts", "err")
    return Sessions(*(np.concatenate([getattr(p, k) for p in parts]) for k in names))


def _rate(w: np.ndarray) -> np.ndarray:
    """Traffic of each window against the average one: a daily cycle with its peak at 15:00 and quieter weekends."""
    hour, day = (w % DAY_WINDOWS) / 6, (w // DAY_WINDOWS) % 7
    return np.asarray((1 + 0.6 * np.cos(2 * np.pi * (hour - 15) / 24)) * np.where(day >= 5, 0.75, 1.0))


def _sizes(r: np.random.Generator, m: int, mean: float, sigma: float) -> np.ndarray:
    return np.maximum(1, r.lognormal(math.log(mean) - sigma**2 / 2, sigma, m).astype(np.int64))


def _spread(r: np.random.Generator, size: np.ndarray, cell_p: np.ndarray, sticky: float = 0.7) -> np.ndarray:
    """Requests of each session per cell: most of a session stays on one thing."""
    main = r.binomial(size, sticky)
    counts = r.multinomial(size - main, cell_p)
    counts[np.arange(len(size)), r.choice(NC, len(size), p=cell_p)] += main
    return np.asarray(counts, dtype=np.int64)


def visitors(r: np.random.Generator, windows: np.ndarray, site: Site, *, drift: bool = False) -> Sessions:
    """The ordinary traffic of those windows, background scanners included. ``drift``: it is another week, so the
    networks have moved a little and a few fingerprints are new."""
    t = np.repeat(windows, r.poisson(site.sessions * _rate(windows)))
    m = len(t)
    hour = (t % DAY_WINDOWS) / 6
    family = r.choice(len(_FAMILIES), m, p=_p(*(f[2] for f in _FAMILIES)))
    # the app is used more in the evening
    family[r.random(m) < 0.25 * np.maximum(0, np.cos(2 * np.pi * (hour - 21) / 24))] = 4
    ja = np.zeros(m, dtype=np.int64)
    first = 0
    for f, (_, values, _, _) in enumerate(_FAMILIES):
        mine = family == f
        ja[mine] = first + r.choice(values, int(mine.sum()), p=_p(*(1 / np.arange(1, values + 1) ** 1.5)))
        first += values
    kind = np.array([f[3] for f in _FAMILIES])[family]
    access = _ZIPF_ACCESS
    if drift:
        access = _p(*(access * r.lognormal(0, 0.25, N_ACCESS)))
        new = (kind == WEB) & (r.random(m) < 0.003)
        ja[new] = r.choice(_CHURN, int(new.sum()))
    asn = _ACCESS[r.choice(N_ACCESS, m, p=access)]
    machine = (kind >= TOOL) & (r.random(m) < 0.6)
    asn[machine] = _HOSTING[r.choice(N_HOSTING, int(machine.sum()), p=_ZIPF_HOSTING)]
    asn[((kind == WEB) & (r.random(m) < 0.0005)) | ((kind == SCAN) & (r.random(m) < 0.02))] = EGRESS
    # a job that runs every night between two and four, from one place: only the same-hour baseline knows it
    nightly = (hour >= 2) & (hour < 4) & (r.random(m) < 0.06)
    ja[nightly], asn[nightly], kind[nightly] = NIGHTLY, _HOSTING[3], TOOL
    counts, err = np.zeros((m, NC), dtype=np.int64), np.zeros((m, NC), dtype=np.int64)
    for k, (mean, sigma) in enumerate(((13, site.sigma), (13, site.sigma), (20, 1.0), (25, 1.5))):
        mine = kind == k
        counts[mine] = _spread(r, _sizes(r, int(mine.sum()), mean, sigma), _CELL_P[k])
        err[mine] = r.binomial(counts[mine], _ERR_P[k])
    return Sessions(t, ja, asn, kind, np.where(kind == SCAN, NOISE, LEGIT), counts, err)


def group(
    r: np.random.Generator, requests: int, clients: int, *, ja: int | np.ndarray, asn: int | np.ndarray,
    cell_p: np.ndarray, err_p: float | np.ndarray, kind: int, label: int, t: int | np.ndarray = 0,
) -> Sessions:  # fmt: skip
    """``requests`` requests shared out among ``clients`` clients that behave alike."""
    clients = max(1, min(clients, requests))
    size = r.multinomial(requests, _p(*r.gamma(4.0, 1.0, clients)))
    counts = np.asarray(r.multinomial(size, cell_p), dtype=np.int64)

    def column(v: int | np.ndarray) -> np.ndarray:  # one value for all, or one per client asked for
        return np.zeros(clients, dtype=np.int64) + (v if isinstance(v, int | np.integer) else np.asarray(v)[:clients])

    err = r.binomial(counts, np.broadcast_to(np.asarray(err_p, dtype=float), (NC,)))
    return Sessions(column(t), column(ja), column(asn), column(kind), column(label), counts, err)


def like_visitors(r: np.random.Generator, requests: int, clients: int, **what: Any) -> Sessions:
    """A group that borrows fingerprint and network from the ordinary browsers."""
    family = r.choice(4, clients, p=_p(0.46, 0.20, 0.06, 0.07))
    first = np.cumsum([0, *(f[1] for f in _FAMILIES)])
    ja = first[family] + np.array([r.integers(min(3, _FAMILIES[f][1])) for f in family])
    return group(r, requests, clients, ja=ja, asn=_ACCESS[r.choice(N_ACCESS, clients, p=_ZIPF_ACCESS)], **what)


def sampled(r: np.random.Generator, s: Sessions, interval: int) -> Sessions:
    """What an adaptive sample returns: one request in ``interval``, with the counts scaled back up."""
    if interval <= 1:
        return s
    counts = r.binomial(s.counts, 1 / interval)
    err = r.binomial(counts, np.divide(s.err, s.counts, out=np.zeros(s.counts.shape), where=s.counts > 0))
    keep = counts.sum(axis=1) > 0
    return replace(s, counts=counts * interval, err=err * interval).pick(keep)


def aggregated(s: Sessions, *weights: np.ndarray) -> tuple[Traffic, list[np.ndarray]]:
    """The table as the database stores it, and the requests of each row that fall under each session weight."""
    i, c = np.nonzero(s.counts)
    n, e = s.counts[i, c], s.err[i, c]
    key = (s.ja[i] << 40) | (s.asn[i] << 4) | c
    unique, inverse = np.unique(key, return_inverse=True)

    def add(v: np.ndarray) -> np.ndarray:
        return np.bincount(inverse, weights=v, minlength=len(unique)).astype(np.int64)

    ja, asn, cell = unique >> 40, (unique >> 4) & 0xFFFFFFFF, unique & 15
    t = Traffic(
        _JA4_ARR[ja], asn.astype(np.int64), _UA_ARR[ja], _METHOD[cell], _PATH[cell], add(n), add(e),
        add(e * _UNKNOWN[c]), add(n * _STATIC[c]),
    )  # fmt: skip
    return t, [add(n * w[i]) for w in weights]


def window_table(r: np.random.Generator, s: Sessions) -> tuple[Traffic, np.ndarray]:
    """The window as the engine receives it, with addresses and full paths, and the label of each row."""
    i, c = np.nonzero(s.counts)
    n, e = s.counts[i, c], s.err[i, c]
    paths = 1 + r.binomial(n - 1, np.array(_DIVERSITY)[s.kind[i]])
    row = np.repeat(np.arange(len(i)), paths)
    last = np.cumsum(paths) - 1  # the last piece of each entry takes what is left
    k = np.ones(len(row), dtype=np.int64)
    k[last] = n - paths + 1
    position = np.arange(len(row)) - np.repeat(last - paths + 1, paths)
    errors = (position < e[row]).astype(np.int64)
    errors[last] = np.maximum(0, e - paths + 1)
    session, cell = i[row], c[row]
    pool = np.where(s.kind[session] == SCAN, 10**6, 900)
    full = [f"{_PATH[x] or '/'}{y}" for x, y in zip(cell.tolist(), r.integers(0, pool).tolist(), strict=True)]
    t = Traffic(
        _JA4_ARR[s.ja[session]], s.asn[session].astype(np.int64), _UA_ARR[s.ja[session]], _METHOD[cell], _PATH[cell],
        k, errors, errors * _UNKNOWN[cell], k * _STATIC[cell],
        ip=np.array([f"c{x}" for x in session.tolist()], dtype=object), full_path=np.array(full, dtype=object),
        status=np.where(errors == k, 404, 200).astype(np.int64), known=np.zeros(len(row), dtype=np.int64),
    )  # fmt: skip
    return t, s.label[session]


# --- scenarios -------------------------------------------------------------------------------------------------

Maker = Callable[[np.random.Generator, Sessions, Site], Sessions]


@dataclass(frozen=True)
class Scenario:
    kind: str  # attack, benign or quiet
    what: str
    window: Maker | None = None  # what is added to the window, given its ordinary traffic
    history: Maker | None = None  # what the previous week already carried
    next_week: Maker | None = None  # what stays the week after, and is legitimate
    site: str = "blog"
    interval: int = 1  # sampling: one request in so many
    ja4: bool = True  # False: the logs carry no fingerprint
    windows: int = 1  # consecutive windows the same thing lasts
    gate: bool = True  # False: the behaviour of the group is not asked about, to see what the bound lets through


def _share(of: Sessions, share: float) -> int:
    return max(1, round(of.total * share / (1 - share)))


def _novel(share: float, clients: int = 30) -> Maker:
    def make(r: np.random.Generator, w: Sessions, site: Site) -> Sessions:
        asn = _ACCESS[r.choice(N_ACCESS, clients, p=_ZIPF_ACCESS)]
        return group(r, _share(w, share), clients, ja=NOVEL, asn=asn, cell_p=_PROBE_P, err_p=0.85, kind=SCAN,
                     label=ATTACK)  # fmt: skip

    return make


def _inside(share: float) -> Maker:
    return lambda r, w, site: like_visitors(
        r, _share(w, share), 200, cell_p=_PROBE_P, err_p=0.85, kind=SCAN, label=ATTACK
    )


def _egress(clients: int) -> Maker:
    """31 December 2026: 377 requests through a shared exit, a browser User-Agent, GET, 54% of 4xx."""
    cells, err = _p(0.4, 0, 0, 0, 0, 0, 0.6, 0, 0, 0), np.array((0.08, 0, 0, 0, 0, 0, 0.85, 0, 0, 0))
    return lambda r, w, site: group(r, 377, clients, ja=0, asn=EGRESS, cell_p=cells, err_p=err, kind=SCAN, label=ATTACK)


def _seeded(r: np.random.Generator, h: Sessions, site: Site) -> Sessions:
    """0.2% of a week with the fingerprint that will attack later: about 600 requests on a small site."""
    n = max(40, round(0.002 * h.total))
    clients = max(4, n // 15)
    return group(r, n, clients, ja=NOVEL, asn=int(_HOSTING[5]), cell_p=_PROBE_P, err_p=0.85, kind=SCAN, label=ATTACK,
                 t=r.integers(0, WEEK, clients))  # fmt: skip


def _ramp(r: np.random.Generator, h: Sessions, site: Site) -> Sessions:
    """The attack was already there, 25% larger each day, until it is 10% of today's window."""
    parts = []
    for day in range(7):
        n = round(0.10 / 1.25 ** (7 - day) * h.counts[h.t // DAY_WINDOWS == day].sum())
        clients = max(1, n // 40)
        parts.append(group(r, n, clients, ja=NOVEL, asn=_ACCESS[r.choice(N_ACCESS, clients, p=_ZIPF_ACCESS)],
                           cell_p=_PROBE_P, err_p=0.85, kind=SCAN, label=ATTACK,
                           t=day * DAY_WINDOWS + r.integers(0, DAY_WINDOWS, clients)))  # fmt: skip
    return join_(*parts)


def _b2b(r: np.random.Generator, w: Sessions, site: Site) -> Sessions:
    return group(r, _share(w, 0.25), 3, ja=B2B, asn=NEW_CLOUD, cell_p=_p(0, 0, 0, 1, 0, 0, 0, 0, 0, 0), err_p=0.35,
                 kind=SCAN, label=NEWCOMER)  # fmt: skip


def _b2b_again(r: np.random.Generator, f: Sessions, site: Site) -> Sessions:
    """The job runs again the week after: one hour, the same size."""
    return group(r, round(6 * 0.33 * f.total / WEEK), 3, ja=B2B, asn=NEW_CLOUD,
                 cell_p=_p(0, 0, 0, 1, 0, 0, 0, 0, 0, 0), err_p=0.35, kind=SCAN, label=NEWCOMER)  # fmt: skip


def _dast(r: np.random.Generator, w: Sessions, site: Site) -> Sessions:
    return group(r, _share(w, 0.15), 1, ja=DAST, asn=NEW_DAST, cell_p=_p(0, 0, 0, 0.25, 0, 0.25, 0.5, 0, 0, 0),
                 err_p=0.5, kind=SCAN, label=NEWCOMER)  # fmt: skip


def _to_new_app(share: float) -> Callable[[np.random.Generator, Sessions], Sessions]:
    def move(r: np.random.Generator, s: Sessions) -> Sessions:
        ja = s.ja.copy()
        ja[(s.kind == APP) & (r.random(len(s)) < share)] = NEW_APP
        return replace(s, ja=ja)

    return move


def _app_loop(r: np.random.Generator, w: Sessions, site: Site) -> Sessions:
    """The new version of the app asks again and again with a token the server no longer accepts."""
    clients = max(5, int((w.kind == APP).sum()))
    asn = _ACCESS[r.choice(N_ACCESS, clients, p=_ZIPF_ACCESS)]
    return group(r, _share(w, 0.30), clients, ja=NEW_APP, asn=asn, cell_p=_p(0, 0, 0, 0.25, 0, 0, 0, 0.25, 0.5, 0),
                 err_p=0.95, kind=APP, label=NEWCOMER)  # fmt: skip


def _campaign(r: np.random.Generator, w: Sessions, site: Site) -> Sessions:
    """Twice the usual traffic on top, a quarter of it from the browser inside a social app, some broken links."""
    cells, err = _p(0.45, 0.05, 0.38, 0.02, 0, 0, 0.10, 0, 0, 0), np.array((0.03,) * 6 + (0.4, 0.03, 0.03, 0.03))
    n, clients = 2 * w.total, 2 * len(w)
    new = group(r, n // 4, clients // 4, ja=IN_APP, asn=_ACCESS[r.choice(N_ACCESS, clients // 4, p=_ZIPF_ACCESS)],
                cell_p=cells, err_p=err, kind=WEB, label=NEWCOMER)  # fmt: skip
    return join_(new, like_visitors(r, n - n // 4, clients, cell_p=cells, err_p=err, kind=WEB, label=LEGIT))


def _campaign_stays(r: np.random.Generator, f: Sessions, site: Site) -> Sessions:
    n = round(0.08 * f.total)
    clients = max(10, n // 13)
    return group(r, n, clients, ja=IN_APP, asn=_ACCESS[r.choice(N_ACCESS, clients, p=_ZIPF_ACCESS)],
                 cell_p=_CELL_P[WEB], err_p=_ERR_P[WEB], kind=WEB, label=NEWCOMER,
                 t=r.integers(0, WEEK, clients))  # fmt: skip


def _to_new_browser(share: float) -> Callable[[np.random.Generator, Sessions], Sessions]:
    def move(r: np.random.Generator, s: Sessions) -> Sessions:
        ja, err = s.ja.copy(), s.err.copy()
        moved = (_FAMILY_ARR[s.ja] == 0) & (r.random(len(s)) < share)
        ja[moved] = NEW_BROWSER
        if share < 0.5:  # on the day of the update a static file it asks for is not there
            err[moved, 2] = r.binomial(s.counts[moved, 2], 0.6)
        return replace(s, ja=ja, err=err)

    return move


def _crawler(share: float, *, all_week: bool = False) -> Maker:
    cells, err = _p(0.4, 0, 0, 0, 0, 0, 0.6, 0, 0, 0), np.array((0.05, 0, 0, 0, 0, 0, 0.9, 0, 0, 0))

    def make(r: np.random.Generator, w: Sessions, site: Site) -> Sessions:
        t: Any = r.integers(0, WEEK, 10) if all_week else 0
        return group(r, _share(w, share), 10, ja=CRAWLER, asn=NEW_CRAWLER, cell_p=cells, err_p=err, kind=SCAN,
                     label=NEWCOMER, t=t)  # fmt: skip

    return make


def _modified(move: Callable[[np.random.Generator, Sessions], Sessions]) -> Maker:
    """Marks a maker that changes the ordinary traffic instead of adding to it."""

    def make(r: np.random.Generator, s: Sessions, site: Site) -> Sessions:
        return move(r, s)

    make.replaces = True  # type: ignore[attr-defined]
    return make


def _scenarios() -> dict[str, Scenario]:
    out: dict[str, Scenario] = {"quiet": Scenario("quiet", "an ordinary window, background scanners included")}
    out["quiet_bound_alone"] = Scenario(
        "selection", "ordinary windows without asking how the group behaves: what the bound lets through", gate=False
    )
    for pct in (1, 3, 5, 10, 30):
        out[f"novel_ja4_{pct}"] = Scenario(
            "attack", f"30 clients with a fingerprint never seen, {pct}% of the window, probing", _novel(pct / 100)
        )
    for pct in (10, 30):
        out[f"inside_visitors_{pct}"] = Scenario(
            "attack", f"200 clients with the visitors' fingerprints and networks, {pct}%, probing unknown paths",
            _inside(pct / 100),
        )  # fmt: skip
    out["shared_egress_2ips"] = Scenario(
        "attack", "31 Dec 2026: 377 requests from 2 addresses behind AS13335, logs without JA4", _egress(2), ja4=False
    )
    out["shared_egress_60ips"] = Scenario("attack", "the same from 60 addresses", _egress(60), ja4=False)
    out["poisoned_baseline_10"] = Scenario(
        "attack", "novel fingerprint at 10% after seeding 0.2% of the previous week with it", _novel(0.10), _seeded
    )
    out["slow_ramp_10"] = Scenario(
        "attack", "novel fingerprint at 10% that grew 25% a day inside the baseline", _novel(0.10), _ramp
    )
    for pct in (1, 2):
        out[f"slow_hour_{pct}"] = Scenario(
            "attack", f"novel fingerprint at {pct}% for a whole hour (6 windows)", _novel(pct / 100, 8), windows=6
        )
    out["b2b_job"] = Scenario(
        "benign", "B2B job never seen: 3 addresses in a cloud, 25%, 35% of 404", _b2b, next_week=_b2b_again
    )
    out["dast_scan"] = Scenario("benign", "contracted DAST from one address, 15%, half of it 404", _dast)
    out["new_app_version"] = Scenario(
        "benign", "75% of the app on a new fingerprint", _modified(_to_new_app(0.75)),
        next_week=_modified(_to_new_app(1.0)),
    )  # fmt: skip
    out["new_app_401_loop"] = Scenario(
        "benign", "new app version looping on 401, 30% of the window", _app_loop, next_week=_modified(_to_new_app(1.0))
    )
    out["marketing_campaign"] = Scenario(
        "benign", "campaign: 3 times the traffic, a quarter from an in-app browser never seen, broken links",
        _campaign, next_week=_campaign_stays,
    )  # fmt: skip
    out["browser_update"] = Scenario(
        "benign", "30% of Chrome on a new fingerprint while a static file answers 404",
        _modified(_to_new_browser(0.3)), next_week=_modified(_to_new_browser(0.8)),
    )  # fmt: skip
    out["new_crawler"] = Scenario(
        "benign", "crawler of an unlisted operator on removed URLs, 20%, 10 addresses", _crawler(0.20),
        next_week=_crawler(0.03, all_week=True),
    )  # fmt: skip
    for name, interval in (("quiet", 10), ("quiet", 100), ("novel_ja4_10", 10), ("novel_ja4_10", 100), ("b2b_job", 10)):
        out[f"{name}_1in{interval}"] = replace(
            out[name], site="shop", interval=interval, what=f"{out[name].what}. Sampled 1 in {interval}"
        )
    for name in ("quiet", "novel_ja4_1", "novel_ja4_3", "novel_ja4_5", "novel_ja4_10", "novel_ja4_30", "slow_hour_1"):
        out[f"{name}_shop"] = replace(out[name], site="shop", what=f"{out[name].what}. Large site")
    return out


SCENARIOS = _scenarios()
# (histories for each site, windows of each scenario for each history)
PROFILES = {"quick": (1, 4), "standard": (2, 10), "full": (3, 20)}
QUICK = ("quiet", "quiet_bound_alone", "novel_ja4_3", "novel_ja4_10", "novel_ja4_30", "inside_visitors_30", "shared_egress_2ips",
         "poisoned_baseline_10", "b2b_job", "dast_scan", "new_app_401_loop", "new_crawler")  # fmt: skip


def _apply(make: Maker | None, r: np.random.Generator, s: Sessions, site: Site) -> Sessions:
    if make is None:
        return s
    return make(r, s, site) if getattr(make, "replaces", False) else join_(s, make(r, s, site))


def _seed(*parts: Any) -> np.random.Generator:
    return np.random.default_rng(zlib.crc32(repr(parts).encode()))


class _History:
    """A week of one site as one scenario sees it: sampled or not, with or without JA4, with what was planted."""

    def __init__(self, seed: int, site_name: str, number: int, sc: Scenario, th: Thresholds):
        site = SITES[site_name]
        self.site, self.sc, self.th = site, sc, th
        r = _seed(seed, site_name, number, "history")
        clean = visitors(r, np.arange(WEEK), site)
        s = _apply(sc.history, _seed(seed, site_name, number, "planted"), clean, site)
        s = sampled(_seed(seed, site_name, number, "sample"), s, sc.interval)
        self.s = s if sc.ja4 else replace(s, ja=_NO_JA4[s.ja])
        day = self.s.t // DAY_WINDOWS
        self.base, (even, recent) = aggregated(
            self.s, (day % 2 == 0).astype(np.int64), (day >= 7 - th.holdout_days).astype(np.int64)
        )
        self.base.n_even, self.base.n_holdout, self.base.sample_interval = even, recent, float(sc.interval)
        size = self.s.counts.sum(1) / sc.interval  # what was observed of each client
        self.base.clustering = float((size**2).sum() / size.sum())
        after = visitors(_seed(seed, site_name, number, "next"), np.arange(WEEK), site, drift=True)
        after = after.pick(after.label != NOISE)
        after = _apply(sc.next_week, _seed(seed, site_name, number, "stays"), after, site)
        self.after, _ = aggregated(after if sc.ja4 else replace(after, ja=_NO_JA4[after.ja]))
        login = np.array([c[1] == "/login" for c in CELLS])
        self.series = [
            np.bincount(self.s.t, weights=v, minlength=WEEK).astype(np.int64)
            for v in (self.s.counts.sum(1), self.s.counts[:, login].sum(1), self.s.err[:, login].sum(1))
        ]

    def at(self, time_of_day: int) -> tuple[Traffic, tuple[list[int], dict[str, list[int]], dict[str, list[int]]]]:
        """The baseline with its same-hour column for that time of day, and the volume of those windows."""
        distance = np.abs((np.arange(WEEK) % DAY_WINDOWS) - time_of_day)
        near = np.minimum(distance, DAY_WINDOWS - distance) <= 6
        _, (hour,) = aggregated(self.s, near[self.s.t].astype(np.int64))
        self.base.n_hour = hour
        totals, requests, failures = (v[near].tolist() for v in self.series)
        return self.base, (totals, {"/login": requests}, {"/login": failures})


def _one(h: _History, seed: tuple[Any, ...], waf: str) -> dict[str, Any]:
    """One repetition: the windows of the scenario, what the engine decides and what its rule does afterwards."""
    sc, site, r = h.sc, h.site, _seed(*seed)
    time_of_day = int(r.integers(0, DAY_WINDOWS - sc.windows))
    base, series = h.at(time_of_day)
    out: dict[str, Any] = {"decision": "nothing", "volume": False}
    for k in range(sc.windows):
        s = _apply(sc.window, r, visitors(r, np.array([WEEK + time_of_day + k]), site), site)
        s = sampled(r, s, sc.interval)
        t, label = window_table(r, s if sc.ja4 else replace(s, ja=_NO_JA4[s.ja]))
        t.sample_interval = float(sc.interval)
        res = analyze(
            t, base, allowed_conditions=CONDITIONS[waf], accepts=REGISTRY[waf].accepts, sensitive=SENSITIVE,
            thresholds=h.th, gate=sc.gate,
        )  # fmt: skip
        out["volume"] |= volume_spike(t, SENSITIVE, *series, h.th) is not None
        if res.decision == ALERT_WITH_RULE and res.rule is not None:
            return out | _outcome(h, res, res.rule, t, label)
        if res.decision == ALERT_WITHOUT_RULE:
            out |= {"decision": "alert", "reason": res.reason[:60]}
    if out["decision"] == "nothing" and out["volume"]:
        out["decision"] = "volume"
    return out


def _network_damage(after: Traffic, rule: Rule) -> float:
    """Share of what the network of the rule sends legitimately the next week that the rule matches. 0 if the rule
    names no network or that network sends nothing."""
    if "asn" not in rule.as_dict():
        return 0.0
    own = after.condition("asn", rule.as_dict()["asn"])
    return float(after.n[own & after.mask(rule)].sum() / max(1, after.n[own].sum()))


def _outcome(h: _History, res: Result, rule: Rule, t: Traffic, label: np.ndarray) -> dict[str, Any]:
    m, hostile = t.mask(rule), label == ATTACK
    harmless = (label == LEGIT) | (label == NEWCOMER)
    after = float(h.after.n[h.after.mask(rule)].sum()) / max(1, h.after.total)
    others = [
        {
            "kind": o.kind, "next_week": float(h.after.n[h.after.mask(o.rule)].sum()) / max(1, h.after.total),
            "recall": float(t.n[t.mask(o.rule) & hostile].sum() / t.n[hostile].sum()) if hostile.any() else 0.0,
        }
        for o in res.options[1:]
    ]  # fmt: skip
    return {
        "level": res.advice.get("level", ""), "why": list(res.advice.get("reasons", ())), "options": others,
        "by_failures": res.by_failures,
        "decision": "rule", "rule": str(rule),
        "recall": float(t.n[m & hostile].sum() / t.n[hostile].sum()) if hostile.any() else 0.0,
        "window_legit": float(t.n[m & harmless].sum() / max(1, t.n[harmless].sum())),
        "next_week": after, "bound": res.collateral_upper, "novel": res.collateral == 0.0,
        "rate_limit": res.recommendation == "rate_limit", "network": _network_damage(h.after, rule),
    }  # fmt: skip


def evaluate_realistic(
    profile: str = "standard", seed: int = 900_000, thresholds: Thresholds | None = None, waf: str = "cloudflare",
    only: Sequence[str] = (),
) -> dict[str, Any]:  # fmt: skip
    """Every scenario on its site. A rule is ``harmful`` when it matches more of the next week's legitimate
    traffic than ``max_collateral`` allows; ``on_target`` when it matches at least half of the attack."""
    th = thresholds or Thresholds()
    histories, windows = PROFILES[profile]
    names = [n for n in SCENARIOS if (n in only if only else profile != "quick" or n in QUICK)]
    out: dict[str, Any] = {}
    for name in names:
        sc = SCENARIOS[name]
        runs = []
        for number in range(histories if sc.site == "blog" else 1):
            h = _History(seed, sc.site, number, sc, th)
            repeat = max(2, windows // sc.windows) * (1 if sc.gate else 5)
            runs += [_one(h, (seed, name, number, k), waf) for k in range(repeat)]
        rules = [x for x in runs if x["decision"] == "rule"]
        decisions = Counter(x["decision"] for x in runs)
        after = [x["next_week"] for x in rules]
        out[name] = {
            "kind": sc.kind, "site": sc.site, "what": sc.what, "windows": len(runs),
            **{k: decisions.get(k, 0) for k in ("rule", "alert", "volume", "nothing")},
            "on_target": sum(x["recall"] >= 0.5 for x in rules),
            "harmful": sum(x > th.max_collateral for x in after),
            "no_history": sum(x["novel"] for x in rules),
            "rate_limit_first": sum(x["rate_limit"] for x in rules),
            "next_week_network_max_pct": round(100 * max((x["network"] for x in rules), default=0.0), 1),
            "next_week_max_pct": round(100 * max(after, default=0.0), 4),
            "next_week_median_pct": round(100 * float(np.median(after)), 4) if after else 0.0,
            "rules": dict(Counter(_shape(x["rule"]) for x in rules).most_common(3)),
            "by_failures": sum(x["by_failures"] for x in rules),
            "levels": {
                level: {
                    "rules": len(of), "on_target": sum(x["recall"] >= 0.5 for x in of),
                    "harmful": sum(x["next_week"] > th.max_collateral for x in of),
                    "why": dict(Counter(code for x in of for code in x["why"]).most_common()),
                }
                for level in LEVELS
                if (of := [x for x in rules if x["level"] == level])
            },
            "options": {
                kind: {
                    "rules": len(of), "on_target": sum(x["recall"] >= 0.5 for x in of),
                    "harmful": sum(x["next_week"] > th.max_collateral for x in of),
                }
                for kind in ("narrower", "wider")
                if (of := [o for x in rules for o in x["options"] if o["kind"] == kind])
            },
            "reasons": dict(Counter(x["reason"] for x in runs if x.get("reason")).most_common(2)),
        }  # fmt: skip
    return {
        "profile": profile,
        "seed": seed,
        "waf": waf,
        "scenarios": out,
        "summary": summary(out),
        "levels": levels(out),
    }


def levels(scenarios: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, int]]:
    """What the rules of each advice level were: on an attack, against new legitimate traffic, and how many did
    harm the week after. Rules on ``selection`` windows are counted: nobody asked how their group behaved, so they are
    the weakest rules the engine can be made to propose."""
    out: dict[str, dict[str, int]] = {}
    for level in LEVELS:
        found = [(x["kind"], x["levels"][level]) for x in scenarios.values() if level in x["levels"]]
        out[level] = {
            "rules": sum(v["rules"] for _, v in found),
            "on_attack": sum(v["on_target"] for k, v in found if k == "attack"),
            "on_new_legitimate": sum(v["rules"] for k, v in found if k == "benign"),
            "harmful": sum(v["harmful"] for _, v in found),
        }
    return out


def _shape(rule: str) -> str:
    """Which conditions a rule has, without its values: «ja4 and method»."""
    return " and ".join(part.split()[0] for part in rule.split(" and "))


def summary(scenarios: Mapping[str, Mapping[str, Any]]) -> dict[str, int]:
    """Good rules: on the attack and harmless the week after. Bad: harmful ones, and any rule against new
    legitimate traffic. Rules against background scanners on a quiet window are neither."""
    attack = [x for x in scenarios.values() if x["kind"] == "attack"]
    benign = [x for x in scenarios.values() if x["kind"] == "benign"]
    selection = [x for x in scenarios.values() if x["kind"] == "selection"]
    return {
        "attack_windows": sum(x["windows"] for x in attack),
        "attack_rules_on_target": sum(x["on_target"] for x in attack),
        "attack_seen": sum(x["rule"] + x["alert"] for x in attack),
        "benign_windows": sum(x["windows"] for x in benign),
        "benign_rules": sum(x["rule"] for x in benign),
        "benign_alerts": sum(x["alert"] for x in benign),
        "quiet_windows": sum(x["windows"] for x in scenarios.values() if x["kind"] == "quiet"),
        "quiet_rules": sum(x["rule"] for x in scenarios.values() if x["kind"] == "quiet"),
        "bound_alone_windows": sum(x["windows"] for x in selection),
        "bound_alone_rules": sum(x["rule"] for x in selection),
        "bound_alone_harmful": sum(x["harmful"] for x in selection),
        "harmful_rules": sum(x["harmful"] for x in scenarios.values() if x["kind"] != "selection"),
    }  # fmt: skip


def as_table(result: Mapping[str, Any]) -> str:
    """The result in a few columns, to compare two versions of the engine by eye or with ``diff``."""
    head = ("scenario", "site", "n", "rule", "alert", "vol", "none", "on target", "harmful", "no hist", "next week max")
    rows: list[tuple[str, ...]] = [head]
    for name, x in result["scenarios"].items():
        rows.append((
            name, x["site"], *(str(x[k]) for k in ("windows", "rule", "alert", "volume", "nothing", "on_target",
                                                   "harmful", "no_history")), f"{x['next_week_max_pct']:.3f}%",
        ))  # fmt: skip
    width = [max(len(row[i]) for row in rows) for i in range(len(head))]
    lines = ["  ".join(c.ljust(w) if i == 0 else c.rjust(w) for i, (c, w) in enumerate(zip(row, width, strict=True)))
             for row in rows]  # fmt: skip
    s = result["summary"]
    lines.append(
        f"attacks: rule on target in {s['attack_rules_on_target']} of {s['attack_windows']}, seen in"
        f" {s['attack_seen']}. new legitimate traffic: rule in {s['benign_rules']} of {s['benign_windows']}."
        f" quiet: rule in {s['quiet_rules']} of {s['quiet_windows']}. harmful rules: {s['harmful_rules']}."
        f" the bound alone: {s['bound_alone_rules']} rules in {s['bound_alone_windows']} quiet windows,"
        f" {s['bound_alone_harmful']} harmful."
    )
    for level, x in result.get("levels", {}).items():
        lines.append(
            f"advice {level}: {x['rules']} rules, {x['on_attack']} on the attack, {x['on_new_legitimate']} against"
            f" new legitimate traffic, {x['harmful']} harmful."
        )
    return "\n".join(lines)
