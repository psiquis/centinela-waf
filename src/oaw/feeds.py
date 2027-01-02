"""Public address lists, downloaded once a day and matched on this installation.

Nothing about the traffic leaves: OAW fetches each list from its publisher and compares the addresses of an alert with
it while the window is still in memory. The alert keeps only totals and a class. Like the rest of the threat
intelligence, it is context for whoever decides: it writes no rule and approves nothing.

Every list is off until an administrator turns it on, and none of them is shipped with OAW.
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import logging
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from oaw import __version__
from oaw.errors import ExternalServiceError
from oaw.http import Client, Network
from oaw.store import Store

log = logging.getLogger("oaw")

CONFIG = "feeds"  # which lists are on, the hour of the daily download and the ranges of your own
DATA = "feed:"  # followed by the list: its ranges and how the last download went
HOUR = 4  # UTC
RETRY = 3600  # after a failed download
GAP = 900  # "Download now" does not fetch again what has just been fetched
MAX_BYTES = 16 * 2**20
MAX_RANGES = 200_000
OWN_RANGES = 500
TOP = 5  # operators named in an alert
# from which share of the requests of an alert it takes the class of a list
MOSTLY_CRAWLERS = 50.0
MUCH_REPORTED = 25.0
MUCH_TOR = 25.0
CLASSES = ("crawlers", "reported", "tor", "none")

Ranges = list[tuple[str, str]]  # network in CIDR notation, who it belongs to ("" if the list does not say)


def prefixes(text: str) -> Iterable[str]:
    """The format the crawler operators publish: {"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}]}."""
    for entry in json.loads(text)["prefixes"]:
        yield entry.get("ipv4Prefix") or entry.get("ipv6Prefix") or ""


def json_lines(text: str) -> Iterable[str]:
    """Spamhaus DROP: one JSON object per line. Lines without "cidr" are notes of the publisher."""
    for line in text.splitlines():
        if line.strip():
            yield json.loads(line).get("cidr", "")


def plain(text: str) -> Iterable[str]:
    """One address or network per line, with or without comments."""
    for line in text.splitlines():
        word = line.split("#", 1)[0].split()
        if word:
            yield word[0]


@dataclass(frozen=True)
class Source:
    label: str
    url: str
    read: Callable[[str], Iterable[str]]


@dataclass(frozen=True)
class Feed:
    name: str
    kind: str  # crawlers | reported | tor
    home: str
    sources: tuple[Source, ...]
    narrowest: tuple[int, int]  # shortest prefix accepted (IPv4, IPv6): a broader one is a broken or tampered list
    gap: int = GAP  # least seconds between two successful downloads


def _crawler(label: str, url: str) -> Source:
    return Source(label, url, prefixes)


_GOOGLE = "https://developers.google.com/static/crawling/ipranges/"
FEEDS: dict[str, Feed] = {
    "crawlers": Feed(
        "Known crawlers", "crawlers", "https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests",
        (
            _crawler("Google", _GOOGLE + "common-crawlers.json"),
            _crawler("Google (special)", _GOOGLE + "special-crawlers.json"),
            _crawler("Bing", "https://www.bing.com/toolbox/bingbot.json"),
            _crawler("Apple", "https://search.developer.apple.com/applebot.json"),
            _crawler("DuckDuckGo", "https://duckduckgo.com/duckduckbot.json"),
            _crawler("OpenAI GPTBot", "https://openai.com/gptbot.json"),
            _crawler("OpenAI search", "https://openai.com/searchbot.json"),
            _crawler("OpenAI ChatGPT-User", "https://openai.com/chatgpt-user.json"),
            _crawler("Anthropic", "https://claude.com/crawling/bots.json"),
            _crawler("Perplexity", "https://www.perplexity.ai/perplexitybot.json"),
            _crawler("Ahrefs", "https://api.ahrefs.com/v3/public/crawler-ip-ranges"),
        ),
        (16, 32),
    ),
    "ipsum": Feed(
        "IPsum (level 3)", "reported", "https://github.com/stamparm/ipsum",
        (Source("IPsum", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", plain),),
        (32, 128),
    ),
    "drop": Feed(
        "Spamhaus DROP", "reported", "https://www.spamhaus.org/drop/terms/",
        (
            Source("DROP", "https://www.spamhaus.org/drop/drop_v4.json", json_lines),
            Source("DROPv6", "https://www.spamhaus.org/drop/drop_v6.json", json_lines),
        ),
        (8, 19),
        gap=20 * 3600,  # its publisher asks for one download a day at most
    ),
    "tor": Feed(
        "Tor exit nodes", "tor", "https://check.torproject.org/torbulkexitlist",
        (Source("Tor", "https://check.torproject.org/torbulkexitlist", plain),),
        (32, 128),
    ),
}  # fmt: skip


# --- configuration --------------------------------------------------------------------


def config(db: Store) -> dict[str, Any]:
    saved = json.loads(db.setting(CONFIG) or "{}")
    return {
        "enabled": [x for x in saved.get("enabled", []) if x in FEEDS],
        "hour": saved.get("hour", HOUR),
        "own": saved.get("own", []),
        "requested": saved.get("requested", {}),
    }


def save(db: Store, settings: Mapping[str, Any]) -> None:
    db.set_setting(CONFIG, json.dumps(dict(settings)))


def own_ranges(lines: Iterable[str]) -> list[str]:
    """The ranges an administrator declares as their own known bots or monitoring. Raises ValueError on the first one
    that is not a network, or that is so broad that it would call half of the internet known."""
    out = []
    for text in lines:
        if not text.strip():
            continue
        net = ipaddress.ip_network(text.strip(), strict=False)
        if net.prefixlen < (16 if net.version == 4 else 32):
            raise ValueError(text.strip())
        out.append(str(net))
    if len(out) > OWN_RANGES:
        raise ValueError(str(len(out)))
    return sorted(set(out))


def data(db: Store, feed: str) -> dict[str, Any]:
    saved: dict[str, Any] = json.loads(db.setting(DATA + feed) or "{}")
    return saved


# --- download -------------------------------------------------------------------------


def download(url: str, network: Network | None) -> str:
    p = urlsplit(url)
    client = Client(
        f"{p.scheme}://{p.netloc}", {"User-Agent": f"open-autonomous-waf/{__version__}"}, wait=20, attempts=1,
        network=network, max_response=MAX_BYTES,
    )  # fmt: skip
    return client.text("GET", p.path)


def _ranges(source: Source, text: str, narrowest: tuple[int, int]) -> list[str]:
    out = []
    for item in source.read(text):
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen >= narrowest[0 if net.version == 4 else 1] and net.is_global:
            out.append(str(net))
        if len(out) > MAX_RANGES:
            raise ExternalServiceError(f"{source.label}: too many entries")
    if not out:
        raise ExternalServiceError(f"{source.label}: no addresses in the answer")
    return out


def refresh(
    db: Store, feed: str, network: Network | None, fetch: Callable[[str, Network | None], str] = download
) -> None:
    """Downloads one list. What fails keeps the previous copy of that source and says so."""
    spec, before = FEEDS[feed], data(db, feed)
    kept: dict[str, list[str]] = before.get("ranges", {})
    ranges: dict[str, list[str]] = {}
    failed = []
    for source in spec.sources:
        try:
            new = _ranges(source, fetch(source.url, network), spec.narrowest)
            if len(new) * 10 < len(kept.get(source.label, [])):  # a truncated or replaced answer
                raise ExternalServiceError(f"{source.label}: suddenly ten times shorter")
            ranges[source.label] = new
        except Exception as e:  # one publisher failing does not stop the others
            log.warning("list %s: %s not updated (%s: %s)", feed, source.label, type(e).__name__, str(e)[:200])
            failed.append(source.label)
            if source.label in kept:
                ranges[source.label] = kept[source.label]
    now = int(time.time())
    after = {
        "ranges": ranges, "failed": failed, "tried": now,
        "updated": before.get("updated", 0) if len(failed) == len(spec.sources) else now,
        "entries": sum(len(x) for x in ranges.values()),
    }  # fmt: skip
    db.set_setting(DATA + feed, json.dumps(after))


def scheduled(now: int, hour: int) -> int:
    """The last time the daily download should have happened."""
    at = now - now % 86400 + hour * 3600
    return at if at <= now else at - 86400


def due(settings: Mapping[str, Any], feed: str, saved: Mapping[str, Any], now: int) -> bool:
    tried, updated = saved.get("tried", 0), saved.get("updated", 0)
    if not tried:
        return True
    if updated and now - updated < FEEDS[feed].gap:
        return False
    if int(settings["requested"].get(feed, 0)) > tried:
        return True
    if saved.get("failed"):
        return bool(now - tried >= RETRY)
    return bool(tried < scheduled(now, int(settings["hour"])))


def refresh_due(
    db: Store, network: Network | None, *, now: int | None = None, heartbeat: Callable[[], None] = lambda: None,
    fetch: Callable[[str, Network | None], str] = download,
) -> list[str]:  # fmt: skip
    t = now or int(time.time())
    settings, done = config(db), []
    for feed in settings["enabled"]:
        if due(settings, feed, data(db, feed), t):
            refresh(db, feed, network, fetch)
            heartbeat()
            done.append(feed)
    return done


# --- matching -------------------------------------------------------------------------


class Index:
    """Which of some networks, if any, holds an address."""

    def __init__(self, ranges: Iterable[tuple[str, str]]):
        spans: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for cidr, label in ranges:
            net = ipaddress.ip_network(cidr)
            spans[net.version].append((int(net.network_address), int(net.broadcast_address), label))
        self.spans: dict[int, list[tuple[int, int, str]]] = {}
        self.starts: dict[int, list[int]] = {}
        for version, items in spans.items():
            merged: list[tuple[int, int, str]] = []
            for start, end, label in sorted(items):
                if merged and start <= merged[-1][1]:  # networks either nest or are apart
                    merged[-1] = (merged[-1][0], max(merged[-1][1], end), merged[-1][2])
                else:
                    merged.append((start, end, label))
            self.spans[version] = merged
            self.starts[version] = [x[0] for x in merged]

    def who(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        n = int(address)
        k = bisect.bisect_right(self.starts[address.version], n) - 1
        if k < 0 or n > self.spans[address.version][k][1]:
            return None
        return self.spans[address.version][k][2]


Cache = dict[str, tuple[int, Index]]  # list -> when it was downloaded, its index


def _index(db: Store, feed: str, cache: Cache) -> tuple[Index, int] | None:
    saved = data(db, feed)
    if not saved.get("ranges"):
        return None
    known = cache.get(feed)
    if known is None or known[0] != saved["tried"]:
        known = saved["tried"], Index((c, label) for label, items in saved["ranges"].items() for c in items)
        cache[feed] = known
    return known[1], saved["updated"]


def classify(db: Store, counts: Mapping[str, int], total: int, cache: Cache) -> dict[str, Any] | None:
    """Totals of one alert against the lists that are on, and the class they give it. ``counts``: requests of each
    address. None if there is nothing to compare with."""
    settings = config(db)
    indexes: list[tuple[str, str, Index, int]] = []
    for feed in settings["enabled"]:
        found = _index(db, feed, cache)
        if found:
            indexes.append((feed, FEEDS[feed].kind, *found))
    if settings["own"]:
        indexes.append(("own", "crawlers", Index((c, "Own ranges") for c in settings["own"]), 0))
    addresses = []
    for text, requests in counts.items():
        try:
            address = ipaddress.ip_address(text.strip())
        except ValueError:
            continue
        addresses.append((getattr(address, "ipv4_mapped", None) or address, requests))
    if not indexes or not addresses or total <= 0:
        return None
    lists, matched = [], dict[str, set[Any]]()
    for feed, kind, index, updated in indexes:
        n = requests_in = 0
        named: dict[str, int] = {}
        for address, requests in addresses:
            label = index.who(address)
            if label is None:
                continue
            n += 1
            requests_in += requests
            named[label] = named.get(label, 0) + requests
            matched.setdefault(kind, set()).add(address)
        lists.append({
            "id": feed, "name": FEEDS[feed].name if feed in FEEDS else "Own ranges", "addresses": n,
            "requests_pct": round(100 * requests_in / total, 1), "updated": updated,
            "labels": sorted(named, key=lambda x: (-named[x], x))[:TOP] if kind == "crawlers" else [],
        })  # fmt: skip
    # of each kind, an address counts once even if two lists name it
    share = {k: 100 * sum(r for a, r in addresses if a in v) / total for k, v in matched.items()}
    cls = (
        "crawlers" if share.get("crawlers", 0) >= MOSTLY_CRAWLERS
        else "reported" if share.get("reported", 0) >= MUCH_REPORTED
        else "tor" if share.get("tor", 0) >= MUCH_TOR
        else "none"
    )  # fmt: skip
    return {"class": cls, "addresses": len(addresses), "lists": lists, "date": int(time.time())}
