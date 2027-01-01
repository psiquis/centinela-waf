"""Shared types: event normalization, neutral rule and traffic table.

The rule is defined with the same operations a WAF can execute (equality, "contains" and
"starts with"). That way, what gets tested against history is exactly what is later
translated into each vendor's dialect.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar
from urllib.parse import unquote

import numpy as np

FIELDS = ("ja4", "asn", "ua", "method", "path")  # the IP is deliberately absent
STORED_FIELDS = ("ja4", "asn", "ua", "method", "path")  # in the order of the table columns
METHODS = frozenset(("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"))
JA4 = re.compile(r"[a-z][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}")
PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,127}")
UA_TOKEN = re.compile(r"[A-Za-z0-9._/-]{3,40}")
STATIC_ASSET = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|mp4)$", re.IGNORECASE)

# WAF actions meaning the request has already been stopped; compared in lowercase and without punctuation
MITIGATED_ACTIONS = frozenset((
    "block", "blocked", "deny", "denied", "drop", "reject", "rejected", "challenge", "jschallenge",
    "managedchallenge", "captcha", "connectionclose", "tarpit",
))  # fmt: skip
EVENT_FIELDS = ("ip", "asn", "ja4", "ua", "method", "path", "status", "waf_action")
REQUIRED = ("method", "path", "status")

# User-Agent fragments that can be used in a rule. It is a closed list: text written by the
# client never reaches a rule, a notification or the LLM.
UA_TOKENS = (
    "Chrome/", "HeadlessChrome/", "Safari/", "Firefox/", "Edg/", "OPR/", "CriOS/", "FxiOS/",
    "Googlebot", "bingbot", "curl/", "Wget/", "python-requests/", "python-httpx/", "aiohttp/",
    "Go-http-client/", "okhttp/", "axios/", "node-fetch", "Java/", "Scrapy/", "PostmanRuntime/",
    "CFNetwork/", "Dart/", "libwww-perl/",
)  # fmt: skip


@dataclass(frozen=True)
class Rule:
    """Conjunction of one to five conditions, vendor independent."""

    conditions: tuple[tuple[str, str | int], ...]

    @classmethod
    def of(cls, data: Mapping[str, Any]) -> Rule:
        """Validates every value: these become text that someone will paste into a WAF."""
        if not data:
            raise ValueError("a rule needs at least one condition")
        cleaned: list[tuple[str, str | int]] = []
        for field_name in sorted(data, key=lambda c: FIELDS.index(c) if c in FIELDS else -1):
            v = data[field_name]
            valid = (
                (field_name == "ja4" and isinstance(v, str) and JA4.fullmatch(v))
                or (field_name == "asn" and type(v) is int and 0 < v < 2**32)
                or (field_name == "ua" and isinstance(v, str) and UA_TOKEN.fullmatch(v))
                or (field_name == "method" and v in METHODS)
                or (field_name == "path" and isinstance(v, str) and PATH_RE.fullmatch(v))
            )
            if not valid:
                raise ValueError(f"invalid condition: {field_name}={v!r}")
            cleaned.append((field_name, v))
        return cls(tuple(cleaned))

    def as_dict(self) -> dict[str, str | int]:
        return dict(self.conditions)

    def __str__(self) -> str:
        sign = {"ua": "contains", "path": "starts with"}
        return " and ".join(f"{c} {sign.get(c, '=')} {v}" for c, v in self.conditions)


class Normalizer:
    """Turns a SIEM record into the values the engine understands."""

    def __init__(self, paths: Iterable[str], extra_tokens: Iterable[str] = ()):
        self.paths = sorted(set(paths), key=lambda r: (-len(r), r))
        self.tokens = tuple(dict.fromkeys((*UA_TOKENS, *extra_tokens)))
        self._ua: dict[str, str] = {}

    @property
    def fingerprint(self) -> str:
        """Identifies how it groups: two histories with different fingerprints are not comparable."""

        def summarize(values: Iterable[str]) -> str:
            return hashlib.sha256(json.dumps(sorted(values)).encode()).hexdigest()[:8]

        return f"r:{summarize(self.paths)}|u:{summarize(self.tokens)}"

    def path_group(self, path: str) -> str:
        """The longest known prefix. Empty if the path starts with none of them."""
        return next((p for p in self.paths if path.startswith(p)), "")

    def ua_group(self, ua: str) -> str:
        """The known tokens it contains, separated by vertical bars."""
        if ua not in self._ua:
            if len(self._ua) > 50_000:  # the attacker can rotate it endlessly
                self._ua.clear()
            inside = [t for t in self.tokens if t in ua]
            self._ua[ua] = "|" + "|".join(inside) + "|" if inside else ""
        return self._ua[ua]


@dataclass
class Traffic:
    """Columnar table. Empty or zero means "unknown" and is never part of a rule."""

    ja4: np.ndarray
    asn: np.ndarray
    ua: np.ndarray
    method: np.ndarray
    path: np.ndarray
    n: np.ndarray
    e4xx: np.ndarray
    probing: np.ndarray
    static_hits: np.ndarray
    n_hour: np.ndarray | None = None  # baseline only: requests at the same time of day
    n_even: np.ndarray | None = None  # baseline only: requests from even days, to check a rule on each half
    n_weekday: np.ndarray | None = None  # baseline only: requests from the same weekday
    ip: np.ndarray | None = None  # window only, never stored
    full_path: np.ndarray | None = None  # window only, never stored
    status: np.ndarray | None = None  # window only
    known: np.ndarray | None = None  # window only: 1 if it belongs to a known actor
    n_holdout: np.ndarray | None = None  # baseline only: requests of the most recent days, kept apart to check a rule
    # one request in so many was really observed and the counts are scaled back up; 1 if nothing was sampled
    sample_interval: float = 1.0
    clustering: float = 0.0  # baseline only: requests of the average request's client in a window; 0 if unknown
    _masks: dict[tuple[str, str | int], np.ndarray] = field(default_factory=dict, repr=False)
    _BASIC: ClassVar[tuple[str, ...]] = (*STORED_FIELDS, "n", "e4xx", "probing", "static_hits")

    @property
    def total(self) -> int:
        return int(self.n.sum())

    def distribution(self, field_name: str, weights: np.ndarray | None = None) -> dict[Any, int]:
        """Requests for each value of the field. Counts in one pass: it does not build a mask per value."""
        col = getattr(self, field_name)
        if not len(col):
            return {}
        uniques, inverse = np.unique(col if col.dtype != object else col.astype(str), return_inverse=True)
        sums = np.bincount(inverse, weights=self.n if weights is None else weights, minlength=len(uniques))
        return dict(zip(uniques.tolist(), sums.astype(np.int64).tolist(), strict=True))

    def condition(self, field_name: str, value: str | int) -> np.ndarray:
        key = (field_name, value)
        if key not in self._masks:
            col = getattr(self, field_name)
            if field_name in ("ua", "path"):
                # few distinct values: the text is compared once per value
                needle = f"|{value}|"
                uniques, inverse = np.unique(col.astype(str), return_inverse=True)
                if_yes = [needle in u if field_name == "ua" else u.startswith(str(value)) for u in uniques]
                self._masks[key] = np.array(if_yes, dtype=bool)[inverse]
            else:
                self._masks[key] = np.asarray(col == value, dtype=bool)
        return self._masks[key]

    def mask(self, rule: Rule | Mapping[str, str | int]) -> np.ndarray:
        as_dict = rule.as_dict() if isinstance(rule, Rule) else rule
        m = np.ones(len(self.n), dtype=bool)
        for field_name, value in as_dict.items():
            m &= self.condition(field_name, value)
        return m

    def filter_(self, m: np.ndarray) -> Traffic:
        def cut(col: np.ndarray | None) -> np.ndarray | None:
            return None if col is None else col[m]

        return Traffic(
            self.ja4[m], self.asn[m], self.ua[m], self.method[m], self.path[m], self.n[m],
            self.e4xx[m], self.probing[m], self.static_hits[m],
            cut(self.n_hour), cut(self.n_even), cut(self.n_weekday), cut(self.ip), cut(self.full_path),
            cut(self.status), cut(self.known), n_holdout=cut(self.n_holdout), sample_interval=self.sample_interval,
            clustering=self.clustering,
        )  # fmt: skip

    def aggregate(self) -> Traffic:
        """One row per combination of fields, without IPs or full paths."""
        groups: dict[tuple[Any, ...], list[int]] = {}
        keys = zip(
            self.ja4.tolist(), self.asn.tolist(), self.ua.tolist(),
            self.method.tolist(), self.path.tolist(), strict=True,
        )  # fmt: skip
        counts = zip(self.n.tolist(), self.e4xx.tolist(), self.probing.tolist(), self.static_hits.tolist(), strict=True)
        for key, values in zip(keys, counts, strict=True):
            row = groups.setdefault(key, [0, 0, 0, 0])
            for i, v in enumerate(values):
                row[i] += v
        out = Traffic.from_rows([(*k, *v) for k, v in groups.items()])
        out.sample_interval = self.sample_interval
        return out

    @classmethod
    def from_rows(cls, rows: list[tuple[Any, ...]]) -> Traffic:
        """Rows (ja4, asn, ua, method, path, n, e4xx, probing, static_hits[, n_hour[, ip, path, status, known]])."""
        width = len(rows[0]) if rows else 9
        cols: list[Any] = list(zip(*rows, strict=True)) if rows else [()] * width
        integers = {1, 5, 6, 7, 8, 9, 12, 13}
        arr: list[Any] = [np.array(c, dtype=np.int64 if i in integers else object) for i, c in enumerate(cols)]
        names = (*cls._BASIC, "n_hour", "ip", "full_path", "status", "known")
        return cls(**dict(zip(names, arr, strict=False)))

    def rows(self) -> list[tuple[Any, ...]]:
        cols = (self.ja4, self.asn, self.ua, self.method, self.path, self.n, self.e4xx, self.probing, self.static_hits)
        return list(zip(*(c.tolist() for c in cols), strict=True))


def _url_path(path: str) -> str:
    """The bare path: some logs carry the whole URL (load balancers) or omit the leading slash (Akamai)."""
    if path.startswith(("http://", "https://")):
        path = "/" + path.split("//", 1)[1].partition("/")[2]
    path = path.split("?", 1)[0]
    return path if path.startswith("/") or path == "*" else "/" + path


def is_actor(actor: Mapping[str, Any], asn: int, ua: str) -> bool:
    """Everything set on the actor must match. With nothing set it matches nobody."""
    want_asn, want_ua = actor.get("asn") or 0, str(actor.get("ua") or "")
    if not want_asn and not want_ua:
        return False
    return (not want_asn or asn == want_asn) and (not want_ua or want_ua.lower() in ua.lower())


class WindowBuilder:
    """Accumulates already normalized events and counts those that could not be read.

    What the WAF has already blocked or challenged is counted apart and does not enter the table: it is neither
    a visitor error nor does it need a rule to stop it.
    """

    def __init__(
        self,
        normalizer: Normalizer,
        *,
        actors: Sequence[Mapping[str, Any]] = (),
        aggregated: bool = False,
        per_record: bool = False,
        with_status: bool = True,
    ):
        """``aggregated`` sums on the fly, without keeping IPs or paths: for backfilling history.

        ``per_record`` keeps one row for each record, to compare with what is known about each one (evaluation).
        """
        self._serial: itertools.count[int] | None = itertools.count() if per_record else None
        self.norm = normalizer
        self.with_status = with_status  # False: the logs do not carry it, so no record is rejected for lacking it
        self.actors = actors
        # a window keeps one row per different (IP, path, status...), not one per record: repeated requests add up
        self.rows: dict[tuple[Any, ...], tuple[int, ...]] = {}
        self._shared: dict[Any, Any] = {}  # equal texts and counts are stored once
        self._sums: dict[tuple[Any, ...], list[int]] | None = {} if aggregated else None
        self.read_count = 0
        self.valid_count = 0
        self.invalid = 0
        self.without_ja4 = 0
        self.without_asn = 0
        self.e5xx = 0
        self.mitigated = 0
        self.known_counts: dict[int, int] = {}  # actor position -> requests
        # requests in the table and how many of them were really observed, if the source scales a sample back up
        self.counted = 0
        self.observed = 0
        self.missing: dict[str, int] = dict.fromkeys(EVENT_FIELDS, 0)  # records lacking each field

    def add_event(self, ev: Mapping[str, Any]) -> None:
        self.read_count += 1
        for field_name in EVENT_FIELDS:
            if ev.get(field_name) in (None, ""):
                self.missing[field_name] += 1
        try:
            n = int(ev.get("n") or 1)
            status = int(ev["status"]) if self.with_status else 0  # 0 counts neither as a 4xx nor as a 5xx
            # a missing field arrives as None: «None» is neither a method nor a path
            method = str(ev["method"] or "").upper()
            path = str(ev["path"] or "")
        except (KeyError, TypeError, ValueError):
            self.invalid += 1
            return
        # 0 is how the logs say that the client left before any answer: common, above all during a flood
        if n < 1 or not (status == 0 or 100 <= status <= 599) or not path or not method:
            self.invalid += n if n > 0 else 1
            return
        self.valid_count += n
        action = str(ev.get("waf_action") or "")
        if action and "".join(c for c in action.lower() if c.isalnum()) in MITIGATED_ACTIONS:
            self.mitigated += n
            return
        try:
            seen = min(n, max(1, int(ev.get("sample") or n)))
        except (TypeError, ValueError):
            seen = n
        self.counted, self.observed = self.counted + n, self.observed + seen
        path = _url_path(path)
        ja4 = str(ev.get("ja4") or "").lower()
        ja4 = ja4 if JA4.fullmatch(ja4) else ""
        try:
            asn = int(str(ev.get("asn") or 0).upper().removeprefix("AS"))
        except ValueError:
            asn = 0
        asn = asn if 0 < asn < 2**32 else 0
        ua = str(ev.get("ua") or "")
        if "%20" in ua and " " not in ua:  # Akamai and CloudFront deliver it encoded
            ua = unquote(ua)
        group = self.norm.path_group(path)
        self.without_ja4 += 0 if ja4 else n
        self.without_asn += 0 if asn else n
        self.e5xx += n if status >= 500 else 0
        known = 0
        for i, actor in enumerate(self.actors):
            if is_actor(actor, asn, ua):
                self.known_counts[i] = self.known_counts.get(i, 0) + n
                known = 1
                break
        key: tuple[Any, ...] = (ja4, asn, self.norm.ua_group(ua), method if method in METHODS else "", group)
        # 429 is set by our own defense when someone goes fast. Counting it as an error
        # turned any crawler that was already being throttled into an attack.
        counts: tuple[int, ...] = (
            n,
            n if 400 <= status < 500 and status != 429 else 0,
            n if status == 404 and not group else 0,
            n if STATIC_ASSET.search(path) else 0,
        )
        if self._sums is not None:
            add_up = self._sums.setdefault(key, [0, 0, 0, 0])
            for i, v in enumerate(counts):
                add_up[i] += v
            return
        once = self._shared.setdefault
        ip = str(ev.get("ip") or "")
        row = (*(once(x, x) for x in key), once(ip, ip), once(path, path), status, known)
        if self._serial is not None:
            row = (*row, next(self._serial))
        if previous := self.rows.get(row):
            counts = tuple(a + b for a, b in zip(previous, counts, strict=True))
        self.rows[row] = once(counts, counts)

    def traffic(self) -> Traffic:
        k = len(STORED_FIELDS)
        if self._sums is not None:
            out = Traffic.from_rows([(*k, *v) for k, v in self._sums.items()])
        else:
            out = Traffic.from_rows([(*row[:k], *counts, 0, *row[k : k + 4]) for row, counts in self.rows.items()])
        out.sample_interval = self.counted / self.observed if self.observed else 1.0
        return out
