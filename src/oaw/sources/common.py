"""What the vendor-API sources share: times, secrets, and splitting a time range that returns too much."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

from oaw.errors import ConfigError, SourceError
from oaw.messages import msg

HOST = re.compile(r"(?=.{4,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def seconds(v: Any) -> float:
    """A moment of a log record in UTC seconds: ISO 8601 with a time zone, or epoch in any of the usual units."""
    if isinstance(v, str) and not v.replace(".", "", 1).isdigit():
        t = datetime.fromisoformat(v)
        if t.tzinfo is None:
            raise ValueError("date without a time zone")
        return t.timestamp()
    s = float(v)
    while s > 1e11:  # milliseconds, microseconds or nanoseconds
        s /= 1000
    return s


def moment(record: Mapping[str, Any], field_name: str) -> int:
    try:
        return int(seconds(record[field_name]))
    except (KeyError, ValueError, TypeError, OverflowError) as e:
        public = msg("result_without_time", field=field_name)
        raise SourceError(f'a result has no understandable time in "{field_name}"', public=public) from e


def iso(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def secret_of(cfg: Mapping[str, Any], env: Mapping[str, str]) -> str:
    name = str(cfg.get("secret_env", ""))
    value = env.get(name, "") if name else ""
    if not value:
        public = msg("connection_secret_missing")
        raise ConfigError(f"environment variable {name or '(secret_env)'} is not set", public=public)
    return value


def setting(cfg: Mapping[str, Any], key: str, pattern: re.Pattern[str], *, optional: bool = False) -> str:
    """A value of the connection or the service that ends up in an address or a query: only its own alphabet."""
    v = cfg.get(key)
    if v in (None, "") and optional:
        return ""
    if not isinstance(v, str) or not pattern.fullmatch(v):
        public = msg("source_field_not_valid", field=key)
        raise ConfigError(f"{cfg.get('type')}: {key} is missing or not valid", public=public)
    return v


def split_range(
    since: int, until: int, query: Callable[[int, int], list[dict[str, Any]] | None]
) -> Iterator[dict[str, Any]]:
    """``query`` returns None when the range holds more rows than one query returns: it is then asked in halves.

    Halves are cut on whole minutes. Nothing is ever returned cut short.
    """
    rows = query(since, until)
    if rows is not None:
        yield from rows
        return
    middle = since + max(60, (until - since) // 2 // 60 * 60)
    if middle >= until:
        raise SourceError(msg("logs_too_much_per_minute"))
    yield from split_range(since, middle, query)
    yield from split_range(middle, until, query)
