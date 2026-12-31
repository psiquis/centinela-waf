"""Synthetic traffic for the demo, the tests and the evaluation.

The attacks mimic patterns publicly described by several vendors. They are not real captures.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import numpy as np

CHROME, SAFARI = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa", "t13d2014h2_a09f3c656075_bbbbbbbbbbbb"
FIREFOX, APP = "t13d1715h2_5b57614c22b0_cccccccccccc", "t13d1312h2_111111111111_dddddddddddd"
NEW_APP, GO = "t13d1313h2_555555555555_888888888888", "t13d190900_222222222222_eeeeeeeeeeee"
PROXY, STANDALONE = "t13d1812h1_333333333333_ffffffffffff", "t13d1011h2_666666666666_777777777777"
HOME, CENTER = (64496, 64497, 64498, 64499, 64500), (64505, 64506)
CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"
)
SAFARI_UA = "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15"
FIREFOX_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"
APP_UA = "MyShop/8.2 okhttp/4.12.0"
TENANTS = ((CHROME, CHROME_UA), (SAFARI, SAFARI_UA), (FIREFOX, FIREFOX_UA), (APP, APP_UA))

PATHS = ["/product/", "/category/", "/static/", "/api/", "/docs/"]
SENSITIVE = ["/login", "/account/reset", "/api/payment"]
_WEB = ("/", "/product/{}", "/category/{}", "/static/a{}.js", "/api/search", "/login", "/account/reset", "/api/payment",
        "/docs/{}")  # fmt: skip
_WEIGHTS = np.array((0.10, 0.22, 0.13, 0.40, 0.06, 0.03, 0.005, 0.025, 0.03))
_APP = ("/api/catalog/{}", "/api/search", "/api/payment", "/login")
_POST = {"/login", "/account/reset", "/api/payment"}

Event = dict[str, Any]


def _ev(ip: str, asn: Any, ja4: str, ua: str, method: str, path: str, status: Any, hostile: bool) -> Event:
    return {"ip": ip, "asn": int(asn), "ja4": ja4, "ua": ua, "method": method, "path": path, "status": int(status),
            "hostile": hostile}  # fmt: skip


def legit(r: np.random.Generator, n: int, *, new_app: bool = False, campaign: bool = False) -> list[Event]:
    weights = _WEIGHTS.copy()
    if campaign:
        weights[1] = 0.55
    weights = weights / weights.sum()
    cli = r.choice(4, n, p=(0.45, 0.25, 0.08, 0.22))
    asn = r.choice(HOME, n, p=(0.33, 0.27, 0.2, 0.12, 0.08))
    est = r.choice((200, 304, 301, 404, 403, 500), n, p=(0.82, 0.10, 0.04, 0.028, 0.007, 0.005))
    web, app = r.choice(len(_WEB), n, p=weights), r.choice(len(_APP), n, p=(0.6, 0.25, 0.05, 0.1))
    ids, ips = r.integers(1, 4 if campaign else 900, n), r.integers(0, 40_000, n)
    out = []
    for i in range(n):
        ja4, ua = TENANTS[cli[i]]
        # the app only talks to the API: no static assets and no pages
        path = (_APP[app[i]] if cli[i] == 3 else _WEB[web[i]]).format(ids[i])
        if new_app and cli[i] == 3 and r.random() < 0.75:
            ja4, ua = NEW_APP, APP_UA.replace("8.2", "9.0")
        out.append(_ev(f"c{ips[i]}", asn[i], ja4, ua, "POST" if path in _POST else "GET", path, est[i], False))
    # the usual scanner noise
    for _ in range(max(2, int(n * 0.004))):
        out.append(_ev(f"r{r.integers(400)}", r.choice((*CENTER, 64507)), GO if r.random() < 0.15 else STANDALONE,
                         "curl/8.5", "GET", f"/x{r.integers(3000)}", 404, False))  # fmt: skip
    return out


def _probes(r: np.random.Generator, n: int) -> list[tuple[str, int]]:
    choose = r.random(n)
    return [
        (f"/s{r.integers(10**6)}" if e < 0.8 else "/api/search" if e < 0.92 else "/login",
         404 if r.random() < 0.85 else 200)
        for e in choose
    ]  # fmt: skip


def _scanner(r: np.random.Generator) -> list[Event]:
    return [_ev(f"a{r.integers(2)}", CENTER[0], GO, CHROME_UA, "GET", path, e, True)
            for path, e in _probes(r, int(r.integers(500, 1500)))]  # fmt: skip


def _rotating(r: np.random.Generator, n: int | None = None) -> list[Event]:
    n = n or int(r.integers(350, 800))
    return [
        _ev(f"a{r.integers(max(2, n // 2))}", CENTER[1] if r.random() < 0.35 else r.choice(HOME), PROXY,
            TENANTS[r.integers(3)][1], "GET", path, e, True)
        for path, e in _probes(r, n)
    ]  # fmt: skip


def _reset_abuse(r: np.random.Generator) -> list[Event]:
    return [_ev(f"a{r.integers(1000)}", r.choice(HOME[:2]), PROXY, CHROME_UA, "POST", "/account/reset", 200, True)
            for _ in range(int(r.integers(600, 1400)))]  # fmt: skip


def _documents(r: np.random.Generator) -> list[Event]:
    return [_ev(f"a{r.integers(40)}", 64509, GO, CHROME_UA, "GET", f"/docs/{r.integers(10**6)}",
                404 if r.random() < 0.3 else 200, True)
            for _ in range(int(r.integers(2000, 5000)))]  # fmt: skip


def _mimic(r: np.random.Generator) -> list[Event]:
    return [_ev(f"a{i}", r.choice(HOME), CHROME, CHROME_UA, "POST", "/login", 401 if r.random() < 0.9 else 200, True)
            for i in range(int(r.integers(400, 900)))]  # fmt: skip


ATTACKS: dict[str, Callable[[np.random.Generator], list[Event]]] = {
    "scanner": _scanner, "rotating_agent": _rotating, "reset_abuse": _reset_abuse,
    "document_theft": _documents, "mimic": _mimic,
}  # fmt: skip
INNOCENT = ("quiet", "campaign", "app_version")


def window(scenario: str, seed: int, *, attack_share: float | None = None) -> list[Event]:
    """Ten minutes of traffic. ``attack_share`` sets what part of the window is hostile."""
    r = np.random.default_rng(seed)
    n = int(r.integers(1200, 3200))
    if scenario == "campaign":
        return legit(r, n * 3, campaign=True)
    evs = legit(r, n, new_app=scenario == "app_version")
    if scenario in ATTACKS:
        evs += (
            _rotating(r, int(len(evs) * attack_share / (1 - attack_share)))
            if attack_share is not None
            else ATTACKS[scenario](r)
        )
    elif scenario not in INNOCENT:
        raise ValueError(f"unknown scenario: {scenario}")
    return evs


def week(seed: int, end: int, *, days: int = 7, by_window: int = 300, step: int = 600) -> list[tuple[int, Event]]:
    """Normal history, with less traffic in the small hours."""
    r = np.random.default_rng(seed)
    out = []
    for start in range(end - days * 86_400, end, step):
        hour = start % 86_400 / 3_600
        out += [(start, e) for e in legit(r, int(by_window * (0.35 if hour < 6 else 1.2)))]
    return out
