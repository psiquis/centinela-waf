"""The full cycle: read the window, decide, store and notify."""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
import traceback
from collections import Counter
from collections.abc import Callable, Container, Iterable, Iterator, Mapping
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from typing import Any

import numpy as np

from oaw import choices, engine, feeds, intel, review
from oaw.appliers import APPLIERS, Applier
from oaw.auth import User
from oaw.brief import brief_of, engine_brief, restored, stored_data, summary, written_by_engine
from oaw.config import Config, Service
from oaw.deploy import deploy_block, labels
from oaw.engine import Result, analyze
from oaw.errors import (
    ConfigError,
    ExternalServiceError,
    ForbiddenError,
    NotFoundError,
    OAWError,
    SourceError,
    WindowError,
    log_detail,
    public_message,
)
from oaw.forwarding import Forwarder
from oaw.http import configure_proxy
from oaw.locks import Locks, across_processes
from oaw.messages import coded, item, join, msg, reread
from oaw.model import EVENT_FIELDS, REQUIRED, Normalizer, Rule, Traffic, WindowBuilder
from oaw.networks import mask_path, network_of
from oaw.notifications import (
    LIFECYCLE_EVENTS,
    Channel,
    ConsoleChannel,
    channel_key,
    create_channels,
    delivery_id,
    event_of,
    subscription,
)
from oaw.sources import Source, create_source, rename_fields
from oaw.sources.capabilities import API_TYPES
from oaw.store import (
    APPROVED,
    DAY,
    EXPIRED,
    HANDLED_ELSEWHERE,
    LEGITIMATE,
    OUTBOX_TTL,
    PENDING,
    REJECTED,
    UNREADABLE,
    Store,
)
from oaw.waf import REGISTRY, CompiledRule, action_of, blocks, compile_rule, is_visible

log = logging.getLogger("oaw")
CHANNEL_BUDGET = 60  # seconds of each pass that one channel may take
MAX_INVALID = 0.05
MAX_NOTE = 2_000
WINDOW_ATTEMPTS = 5  # failed reads before writing a window off as unreadable
NOT_ANALYZED = "window_not_analyzed"
APPLY_GRACE = 300  # seconds to wait for a rule whose creation was never confirmed to show up
REF_PREFIX = "oaw_"
BACKFILL_CHUNK = 6 * 3_600  # what is asked for at once when backfilling history by ranges
CLOSED_BY_PERSON = (REJECTED, LEGITIMATE, HANDLED_ELSEWHERE)  # closed by a person: the rule must not stay in place
PROPOSAL_ACTIONS = (
    "approve", "apply", "reject", "legitimate", "handled_elsewhere", "mark_applied", "mark_withdrawn", "withdraw",
)  # fmt: skip
WITHDRAW_ASKED = "withdraw_requested"  # in the history: a person asked to take the rule out before its term
# process-wide: the watcher and the web requests each use their own core
DECISION_LOCKS = Locks()
REVIEW_MARGIN = 5  # seconds, over the time of the panel, before an alert is notified without waiting for it
PENDING_TTL = 7 * DAY  # a rule nobody decides on is no longer good after this
LATE_WITHDRAWAL = 15 * 60  # a rule in the WAF this long after its term is something whoever runs the server is told
UNKNOWN_RULE = "unknown_rule:"  # setting per rule found in a WAF with our mark and no alert behind it


def priority(
    has_rule: bool, verdict: str | None, signals: Mapping[str, bool], measurements: Mapping[str, Any] | None = None
) -> int:
    """1 high, 2 normal, 3 low. ``verdict`` is None if no model has given an opinion.

    High is what is doing damage now: a sensitive path with failures or a big share of the traffic, half of
    all the traffic, or the server failing. Low is what a person would not miss much.
    """
    if verdict == "benign":
        return 3
    m = measurements or {}
    share, failing = float(m.get("share_pct", 0)), float(m.get("pct_5xx", 0))
    sensitive = bool(signals.get("sensitive_path"))
    if (sensitive and (signals.get("errors") or share >= 20)) or share >= 50 or failing >= 5:
        return 1
    if not has_rule and not sensitive and share < 10 and verdict in (None, "unsure"):
        return 3
    return 2


def signature_of(res: Result) -> str:
    """What makes two windows the same attack: who it is, not every share that moved along with it."""
    focus = res.focus.as_dict() if res.focus else {}
    who = {k: v for k, v in focus.items() if k in ("ja4", "asn")}
    for key in ("path", "ua"):
        if not who and key in focus:
            who = {key: focus[key]}
    values = who or {x.field: x.value for x in res.shifts}
    return "focus:" + json.dumps(sorted((k, str(v)) for k, v in values.items()))


def _span(seconds: int) -> str:
    """A length of time as a person says it: "25 min", "5 h 10 min", "2 d 3 h"."""
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    if minutes < 24 * 60:
        return f"{minutes // 60} h {minutes % 60} min"
    return f"{minutes // 1440} d {minutes % 1440 // 60} h"


def _send(channel: Channel, p: Mapping[str, Any], rule: CompiledRule | None) -> str:
    """Returns the error, or "" if it went well."""
    try:
        channel.send(p, rule)
    except OAWError as e:
        return public_message(e)
    except Exception as e:  # the message of another exception may carry the URL with its token
        return msg("unexpected_failure", kind=type(e).__name__)
    return ""


class Core:
    def __init__(
        self,
        cfg: Config,
        env: Mapping[str, str] | None = None,
        *,
        store: Store | None = None,
        console: bool = True,
    ):
        self.console = console  # the server does not write alerts to its output: they would end up in a log
        self.decide_hint = True  # whether a notification says how to decide; "oaw demo" has nowhere to decide
        self.db = store or Store(cfg.database)
        self._intel_cache: intel.Cache = {}
        self._feed_cache: feeds.Cache = {}
        self.env: Mapping[str, str] = os.environ if env is None else env
        self.errors: dict[str, str] = {}  # last failure of each service, to show it
        self.should_stop: Callable[[], bool] = lambda: False  # checked between one window and the next
        self.fill_gaps = True  # the server's watcher does it itself, with its own waits after a failure
        self._wait: dict[str, tuple[int, float]] = {}  # service -> (consecutive failures, not before)
        # services at once. The watcher and the command line set the one in the configuration
        self.workers = 1
        self._threads: ThreadPoolExecutor | None = None
        self._idle: queue.SimpleQueue[tuple[int, Core]] = queue.SimpleQueue()
        # held to give a core back and to declare the workers closed, so that none is returned to a drained queue
        self._idle_guard = threading.Lock()
        self._closed = threading.Event()
        self._generation = 0  # changes on reload: the previous one is closed when it becomes free
        self._running: dict[str, Future[None]] = {}  # service -> its last parallel pass
        self.reload(cfg)

    def reload(self, cfg: Config, env: Mapping[str, str] | None = None) -> None:
        """Changes the inventory or the secrets without reopening the database. If it fails, it stays as it was."""
        env = self.env if env is None else env
        network = cfg.network if cfg.soc else None
        panel = None
        if any(cfg.agents.values()):
            panel = review.Panel(
                cfg.models, cfg.agents, env, timeout=cfg.review_timeout, budget=min(cfg.review_budget, cfg.service_timeout_seconds), network=network,
                from_web=cfg.models_from_web,
            )  # fmt: skip
        channels: list[Channel] = create_channels(cfg.notifications, env, mail=cfg.mail())
        previous = getattr(self, "cfg", None)
        if previous is not None:
            if (cfg.notifications, cfg.tenant_notifications, cfg.mail_server, env) != (
                previous.notifications,
                previous.tenant_notifications,
                previous.mail_server,
                self.env,
            ):
                self.db.forget_backoffs()
            # what has been fixed is tried again without waiting
            for name in list(self._wait):
                if env != self.env or cfg.services.get(name) != previous.services.get(name):
                    del self._wait[name]
        self.cfg, self.env, self.panel, self.channels = cfg, env, panel, channels
        configure_proxy(cfg.use_proxy)
        # the addresses of the inventory are entered by a web user; those of the file, by whoever administers the machine
        self.network = network
        self._appliers: dict[tuple[str, str], Applier] = {}
        self._generation += 1
        self._close_idle()
        self._sources: dict[str, Source] = {}
        self._norm = {n: Normalizer(s.paths, s.ua_tokens) for n, s in cfg.services.items()}

    def source(self, s: Service) -> Source:
        if s.name not in self._sources:
            cfg = s.source
            if cfg.get("type") == "opensearch":
                columns = {str(v).partition("[")[0] for v in s.field_names.values()}
                cfg = {**cfg, "columns": columns | {str(cfg.get("time_field", "@timestamp"))}}
            self._sources[s.name] = create_source(cfg, self.env, self.network)
        return self._sources[s.name]

    # --- reading -------------------------------------------------------------------

    def actors_for(self, s: Service, moment: int) -> list[dict[str, Any]]:
        """Those of the configuration and those registered from the web that have not expired at ``moment``."""
        fixed_ones = [a for a in s.actors if a["expires"] is None or a["expires"] > moment]
        return [*fixed_ones, *self.db.actors(s.name, moment)]

    def read_window(self, s: Service, start: int, seconds: int | None = None) -> WindowBuilder:
        """Reads the whole window or fails. Deciding on partial data is worse than not deciding."""
        c = WindowBuilder(self._norm[s.name], actors=self.actors_for(s, start), with_status=s.has_status)
        limit = time.monotonic() + self.cfg.service_timeout_seconds
        try:
            for i, record in enumerate(self.source(s).read(start, start + (seconds or s.window_minutes * 60)), 1):
                if i > s.max_events:
                    raise WindowError(
                        f"more than {s.max_events} records in the window: group them in the query or raise max_events",
                        public=msg("window_too_many_records", maximum=s.max_events),
                        cause="volume",
                    )
                if i % 1_000 == 0 and time.monotonic() > limit:
                    raise SourceError(
                        f"reading the window takes longer than {self.cfg.service_timeout_seconds} s",
                        public=msg("siem_too_slow"),
                    )
                c.add_event(rename_fields(record, s.field_names))
        except ExternalServiceError as e:
            raise SourceError(str(e), public=e.public) from e
        total = c.valid_count + c.invalid
        if not total:
            log.warning("%s: window %d has no records, check that the SIEM receives them", s.name, start)
        if total and c.invalid / total > MAX_INVALID:
            raise self._unreadable(s, c)
        if c.valid_count and c.without_ja4 / c.valid_count > 0.5:
            log.warning("%s: %.0f %% of the traffic without JA4", s.name, 100 * c.without_ja4 / c.valid_count)
        return c

    @staticmethod
    def missing_fields(s: Service, c: WindowBuilder) -> list[dict[str, Any]]:
        """Which fields are missing from the records read and which name was looked for for each one."""
        out = []
        for field_name in EVENT_FIELDS:
            if s.source.get("type") in API_TYPES and field_name not in s.field_names:
                continue  # that source does not have the field: the service limits already say so
            if c.read_count and c.missing[field_name]:
                out.append({
                    "field": field_name, "name": s.field_names.get(field_name, ""), "required": field_name in REQUIRED,
                    "percentage": round(100 * c.missing[field_name] / c.read_count, 1),
                })  # fmt: skip
        return out

    def _unreadable(self, s: Service, c: WindowBuilder) -> WindowError:
        total = c.valid_count + c.invalid
        missing_ones = [
            f'{x["field"]} (looked for in "{x["name"]}", missing in {x["percentage"]:.0f}%)'
            for x in self.missing_fields(s, c)
            if x["required"]
        ]
        counts = {"invalid": c.invalid, "total": total}
        text = (
            msg("read_missing_fields_detail", missing="; ".join(missing_ones), **counts)
            if missing_ones
            else msg("read_missing_fields", **counts)
        )
        return WindowError(text, public=text)

    def pending(self, s: Service, now: int, days: int | None = None) -> list[int]:
        """Closed windows not yet processed, from oldest to newest. One that overlaps something stored with
        another length counts as processed."""
        step, end = s.window_minutes * 60, s.cutoff(now)
        if days is not None:
            since = -(-(end - days * DAY) // step) * step
        else:
            last = self.db.stored_until(s.name, s.window_minutes)
            # after a long stop at most one day is analyzed here: the earlier part is filled by "backfill_gap"
            since = max(-(-last // step) * step, end - DAY) if last is not None else end - step
        done_count = self.db.covered(s.name, since, end, s.window_minutes)
        return [t for t in range(since, end, step) if t not in done_count]

    def gap(self, s: Service, now: int) -> list[int]:
        """Windows that after a stop of more than a day would be left without history and unanalyzed."""
        step, last = s.window_minutes * 60, self.db.stored_until(s.name, s.window_minutes)
        end = s.cutoff(now)
        if last is None or last >= end - DAY:
            return []
        first = -(-max(last, end - s.baseline_days * DAY) // step) * step
        done_count = self.db.covered(s.name, first, end - DAY, s.window_minutes)
        return [t for t in range(first, end - DAY, step) if t not in done_count]

    def fill_gap(self, s: Service, now: int) -> int:
        """Loads the gap as history, without alerts. Has to be done before analyzing anything newer."""
        windows = self.gap(s, now)
        if windows:
            since, until = (datetime.fromtimestamp(t, UTC) for t in (windows[0], windows[-1] + s.window_minutes * 60))
            log.warning(
                "%s: long stop, %s to %s is loaded as history and not analyzed",
                s.name, since.isoformat(), until.isoformat(),
            )  # fmt: skip
            return self._load_windows(s, windows)
        return 0

    # --- decision ------------------------------------------------------------------

    def backfill(self, s: Service, days: int, now: int | None = None) -> int:
        """Fills the baseline without raising alerts. Returns how many windows it loaded."""
        windows = self.pending(s, now or int(time.time()), days)
        return self._load_windows(s, windows)

    def _load_windows(self, s: Service, windows: list[int]) -> int:
        grouping = self._norm[s.name].fingerprint
        self.db.stamp_grouping(s.name, grouping, s.window_minutes)
        by_ranges = getattr(self.source(s), "by_ranges", False)
        step, done_count = s.window_minutes * 60, 0
        while done_count < len(windows):
            if by_ranges and self.should_stop():
                break
            chunk = [t for t in windows[done_count : done_count + max(1, BACKFILL_CHUNK // step)]]
            chunk = [t for t in chunk if t < chunk[0] + BACKFILL_CHUNK]
            loose = chunk
            if by_ranges:
                try:
                    loose = self._load_chunk(s, chunk)
                except (ExternalServiceError, OAWError) as e:
                    log.warning("%s: cannot read by ranges, continuing window by window: %s", s.name, e)
                    by_ranges = False
            for i, start in enumerate(loose):
                if self.should_stop():
                    return done_count + len(chunk) - len(loose) + i
                self._load_one(s, start, grouping)
            done_count += len(chunk)
            log.info("%s: %d of %d windows loaded", s.name, done_count, len(windows))
        return done_count

    def _load_one(self, s: Service, start: int, grouping: str) -> None:
        try:
            c = self.read_window(s, start)
        except WindowError as e:
            if not self._give_up_on_window(s, start, e, notify_pending=False):
                raise
            return
        with self.db.transaction():
            t = c.traffic().aggregate()
            self.db.save_window(
                s.name, start, t, "history", grouping, e5xx=c.e5xx, mitigated=c.mitigated, minutes=s.window_minutes
            )

    def _load_chunk(self, s: Service, chunk: list[int]) -> list[int]:
        """Reads several windows in a single query. Returns those that have to be read one by one."""
        step, grouping = s.window_minutes * 60, self._norm[s.name].fingerprint
        by_window = {t: WindowBuilder(self._norm[s.name], aggregated=True, with_status=s.has_status) for t in chunk}
        limit = time.monotonic() + self.cfg.service_timeout_seconds
        source = self.source(s)
        for i, (t, record) in enumerate(source.read_range(chunk[0], chunk[-1] + step, step), 1):  # type: ignore[attr-defined]
            c = by_window.get(t // step * step)
            if c is None:
                continue
            if c.read_count >= s.max_events:
                raise SourceError(msg("window_records_over", maximum=s.max_events))
            if i % 1_000 == 0 and time.monotonic() > limit:
                raise SourceError(msg("range_too_slow"))
            c.add_event(rename_fields(record, s.field_names))
        loose = []
        with self.db.transaction():
            for start, c in by_window.items():
                total = c.valid_count + c.invalid
                if total and c.invalid / total > MAX_INVALID:
                    loose.append(start)
                    continue
                traffic = c.traffic()
                self.db.save_window(
                    s.name, start, traffic, "history", grouping, e5xx=c.e5xx, mitigated=c.mitigated,
                    minutes=s.window_minutes,
                )  # fmt: skip
        return loose

    def stale_history(self, s: Service, now: int | None = None) -> int:
        """History windows grouped with paths or browser names other than the current ones."""
        t = now or int(time.time())
        return len(self.db.stale_windows(s.name, t - s.baseline_days * DAY, t, self._norm[s.name].fingerprint))

    def reload_history(self, s: Service, maximum: int = 144, now: int | None = None) -> tuple[int, int]:
        """Reads the outdated windows again, the most recent first. Returns how many are done and how many remain.

        What the SIEM no longer keeps stays as it is: a window with data is never swapped for an empty one.
        """
        t = now or int(time.time())
        grouping = self._norm[s.name].fingerprint
        old_windows = self.db.stale_windows(s.name, t - s.baseline_days * DAY, t, grouping)
        done_count = 0
        for start in old_windows[:maximum]:
            c = self.read_window(s, start, (self.db.window_minutes(s.name, start) or s.window_minutes) * 60)
            traffic = c.traffic().aggregate()
            if not traffic.total and self.db.window_total(s.name, start):
                continue
            self.db.replace_window(s.name, start, traffic, grouping, e5xx=c.e5xx, mitigated=c.mitigated)
            done_count += 1
        return done_count, len(old_windows) - done_count

    def origin_down(self, s: Service, now: int) -> str:
        """If in the last hour the site answers with many more 5xx than usual, said in one line.

        It is not an attack signal and raises no alerts: it is so that whoever looks knows the origin is in trouble.
        """
        total, failures, _ = self.db.origin(s.name, now - 3_600, now)
        before, failures_before, _ = self.db.origin(s.name, now - s.baseline_days * DAY, now - 3_600)
        share, base = failures / total if total else 0.0, failures_before / before if before else 0.0
        if total < 100 or share <= max(0.10, 4 * base):
            return ""
        return msg("origin_failing", percent=f"{100 * share:.0f}")

    def enough_baseline(self, s: Service, start: int) -> bool:
        seconds = self.db.analyzed_seconds(s.name, start - s.baseline_days * DAY, start, s.window_minutes)
        return seconds >= s.min_baseline_days * DAY

    def _ignored(self, s: Service, start: int) -> list[str]:
        """Fields whose history was grouped in another way: comparing them would give false shifts."""
        paths, tokens = self._norm[s.name].fingerprint.split("|")
        groupings = [n.split("|") for n in self.db.groupings(s.name, start - s.baseline_days * DAY, start)]
        out = [c for c, i, mine in (("path", 0, paths), ("ua", 1, tokens)) if any(n[i] != mine for n in groupings)]
        if out:
            log.warning("%s: %s not used, reload the history", s.name, " or ".join(out))
        return out

    def process(self, s: Service, start: int) -> tuple[str, str | None]:
        """Decides on a window and stores everything in the same transaction."""
        reading = self.read_window(s, start)
        full = reading.traffic()
        rest, duplicates = self._set_aside_known(s, full, start)
        ignored: list[str] = []
        if not self.enough_baseline(s, start):
            res = Result(engine.INSUFFICIENT_BASELINE, reason=msg("history_days_missing"))
        else:
            ignored = self._ignored(s, start)
            res = analyze(
                rest,
                self.db.baseline(
                    s.name, start, s.baseline_days, s.thresholds.min_weekday_days, s.thresholds.holdout_days
                ),
                allowed_conditions=s.allowed_conditions, accepts=REGISTRY[s.waf].accepts, waf_conditions=REGISTRY[s.waf].conditions, sensitive=s.sensitive, exceptions=s.exceptions, thresholds=s.thresholds,
                protected_window=full, ignored=ignored, protect_crawlers=s.protect_crawlers,
                without_status=not s.has_status,
            )  # fmt: skip
        end = start + s.window_minutes * 60
        if res.decision == engine.ALERT_WITH_RULE and self.db.in_deployment(s.name, start, end):
            res.decision, res.rule, res.reason, res.extra_rules = (
                engine.ALERT_WITHOUT_RULE,
                None,
                msg("deployment_in_progress"),
                [],
            )
        if res.decision == engine.ALERT_WITHOUT_RULE and any(x.code == "no_identity" for x in s.limits):
            res.reason = join(res.reason, msg("no_identity"))
        spike = self._volume(s, start, rest)
        if (
            res.decision == engine.ALERT_WITHOUT_RULE
            and res.focus
            and full.known is not None
            and bool((full.mask(res.focus) & (full.known == 1)).any())
        ):
            res.reason = join(res.reason, msg("would_touch_known_actor"))
        signature = signature_of(res)
        if spike and res.decision not in (engine.ALERT_WITH_RULE, engine.ALERT_WITHOUT_RULE):
            reason = self._volume_reason(spike)
            res.decision = engine.VOLUME_ALERT
            res.reason = join(reason, msg("sampled_volume")) if s.sampled else reason
            signature = f"volume:{spike['path']}"
        alert = res.decision in (engine.ALERT_WITH_RULE, engine.ALERT_WITHOUT_RULE, engine.VOLUME_ALERT)
        since = start - self.cfg.silence_hours * 3600
        duplicate = self.db.duplicate(s.name, signature, since, start) if alert else None
        if alert and not duplicate and res.decision == engine.ALERT_WITHOUT_RULE:
            # with nothing to decide, one alert a day per service is enough to look at it
            duplicate = self.db.pending_without_rule(s.name, start - start % DAY)
        data = stored_data(res)
        if s.limits:
            data["limits"] = [item(x) for x in s.limits]
        if s.sampled:
            data["sampled"] = True
        campaign = ""
        if spike:
            data["volume"] = spike
        if reading.mitigated:
            data["measurements"] = {**data["measurements"], "mitigated": reading.mitigated}
        if reading.known_counts:
            actors = self.actors_for(s, start)
            data["actors"] = [{"note": actors[i]["note"], "requests": n} for i, n in reading.known_counts.items()]
        if alert and not duplicate:
            data["context"], campaign = self._context(s, start, rest, res)
            if not s.has_status and data["context"]:
                data["context"]["statuses"] = []
        if ignored:
            data["ignored"] = ignored
        panel = self.panel if alert and not duplicate and s.use_llm else None
        if alert and not duplicate:
            data["facts"] = self._facts(
                s, start, reading, full.total, campaign, volume_only=signature.startswith("volume:")
            )
        pid = None
        created: list[str] = []
        with self.db.transaction():
            self.db.save_window(
                s.name, start, full.aggregate(), res.decision, self._norm[s.name].fingerprint,
                e5xx=reading.e5xx, mitigated=reading.mitigated, volume=spike is not None, minutes=s.window_minutes,
                clustering=engine.clustering(full),
            )  # fmt: skip
            for r in dict.fromkeys([*duplicates, *([duplicate] if duplicate else [])]):
                self.db.seen_again(r, start)
                again = r == duplicate and res.decision == engine.ALERT_WITHOUT_RULE
                if again and self.db.raise_priority(r, priority(False, None, res.signals, res.measurements)):
                    self.db.remind(r, start, 0)
                if self.cfg.reminder_hours:
                    self.db.remind(r, start, self.cfg.reminder_hours * 3600)
            if alert and not duplicate:
                urgency = self._urgency(res, spike, None)
                waiting = review.waiting(int(time.time() + panel.budget) + REVIEW_MARGIN) if panel else None

                def create(rule: Rule | None, data: dict[str, Any]) -> str:
                    alert_ = {"data": data, "rule": rule, "decision": res.decision}
                    created.append(self.db.create_proposal(
                        s.name, start, res.decision, signature, rule, data, tenant=s.tenant, priority=urgency,
                        campaign=campaign, brief=written_by_engine(alert_, self.language_of(s.tenant)), panel=waiting,
                    ))  # fmt: skip
                    return created[-1]

                if res.extra_rules:
                    data["rule_set"] = {"rules": len(res.extra_rules) + 1, "coverage": res.combined_coverage}
                pid = create(res.rule, data)
                for o in res.extra_rules:
                    # the options and the advice are those of the first rule of the set
                    create(o.rule, {k: v for k, v in data.items() if k not in ("rule_options", "advice", "network")} | {
                        "coverage": o.coverage, "matches": o.matches, "collateral": o.collateral,
                        "collateral_upper": o.collateral_upper, **({"network": o.network} if o.network else {}),
                    })  # fmt: skip
        if panel and created:
            # the alert is already there, with the brief of the engine: whatever happens now, it is not lost
            self._review(panel, s, created, res, data, spike)
        if created:
            self._intel(s, created, rest, res)
        return res.decision, pid

    def _intel(self, s: Service, pids: list[str], window: Traffic, res: Result) -> None:
        """Asks the threat intelligence services of the client about the addresses of an alert that is already stored.
        Only totals are kept."""
        try:
            lists = feeds.config(self.db)
            if not (intel.configured(self.db, s.tenant) or lists["enabled"] or lists["own"]):
                return
            if window.known is not None:
                window = window.filter_(window.known == 0)
            focus = res.rule or res.focus
            group = window.filter_(window.mask(focus)) if focus else window
            if group.ip is None:
                return
            counts: Counter[str] = Counter()
            for address, k in zip(group.ip.tolist(), group.n.tolist(), strict=True):
                counts[address] += k
            counts.pop("", None)
            known = feeds.classify(self.db, counts, int(group.total), self._feed_cache)
            if known:
                for pid in pids:
                    self.db.add_feeds(pid, known)
            found = intel.lookup(
                self.db, s.tenant, self.env, self.cfg.network, counts, int(group.total), self._intel_cache
            )
            if found:
                for pid in pids:
                    self.db.add_intel(pid, found)
        except Exception as e:  # the alert stays as it is
            where = "".join(traceback.format_tb(e.__traceback__))
            log.error("%s: threat intelligence failed (%s)\n%s", s.name, type(e).__name__, where)

    @staticmethod
    def _urgency(res: Result, spike: Mapping[str, Any] | None, verdict: str | None) -> int:
        if res.decision == engine.VOLUME_ALERT:
            return 1 if spike and spike["path"] else 2
        return priority(res.rule is not None, verdict, res.signals, res.measurements)

    def language_of(self, tenant: str) -> str:
        return self.cfg.tenant_languages.get(tenant, self.cfg.language)

    def _facts(
        self, s: Service, start: int, reading: WindowBuilder, total: int, campaign: str, *, volume_only: bool
    ) -> dict[str, Any]:
        """What the brief tells and the engine does not know. Figures and closed values only: some of it goes to a
        model."""
        seconds = self.db.analyzed_seconds(s.name, start - s.baseline_days * DAY, start, s.window_minutes)
        action = "block" if blocks(s.waf, s.waf_options) else "challenge" if is_visible(s.waf, s.waf_options) else "log"
        same = {"campaign": campaign, "window_start": start, "service": s.name}
        out: dict[str, Any] = {
            "window_minutes": s.window_minutes, "history_days": max(1, round(seconds / DAY)), "action": action,
            "expiry_hours": self.cfg.expiry_hours, "known_actor_present": bool(reading.known_counts),
            "deployment_window": self.db.in_deployment(s.name, start, start + s.window_minutes * 60),
            "volume_only": volume_only,
            # only those of the same client: one is not told what happens to another
            "similar_on_other_services": self.db.same_campaign(same, [s.tenant]),
        }  # fmt: skip
        if reading.mitigated:
            out["waf_already_mitigated_pct"] = round(100 * reading.mitigated / (total + reading.mitigated), 1)
        return out

    def _review(
        self, panel: review.Panel, s: Service, pids: list[str], res: Result, data: dict[str, Any],
        spike: Mapping[str, Any] | None,
    ) -> None:  # fmt: skip
        """Has the panel read an alert that is already stored. It takes ``panel.budget`` seconds at most.

        The rules of a set are read together, once: the others get its verdict and keep a brief of their own.
        """
        try:
            language = self.language_of(s.tenant)
            others = [
                {"conditions": o.rule.as_dict(), "coverage": o.coverage, "collateral_upper": o.collateral_upper}
                for o in res.extra_rules
            ]
            facts, labels = summary(data, res.rule, others)
            by_engine = engine_brief(facts, data, res.decision, language)
            weight_of = review.weights(*review.tally(self.db.reviews([s.tenant])))
            brief, opinion = panel.run(facts, data, by_engine, language, weight_of)
            brief, opinion = restored(brief, labels), review.restored_panel(opinion, labels, language)
            urgency = self._urgency(res, spike, opinion["verdict"])
            why = reread(opinion["derivation"][0])
            told = msg("history_panel_against" if opinion["advises_against"] else "history_panel", why=why)
            with self.db.transaction():
                self.db.save_review(pids[0], brief, opinion, urgency, told)
                for pid in pids[1:]:
                    own = dict(self.db.proposal(pid)["brief"])
                    if opinion["verdict"]:
                        own |= {"verdict": opinion["verdict"], "confidence": opinion["confidence"]}
                    self.db.save_review(pid, own, {**opinion, "copy_of": pids[0]}, urgency, told)
        except Exception as e:  # the alert stays with the brief of the engine, and is notified when its time is over
            where = "".join(traceback.format_tb(e.__traceback__))
            log.error("%s: the review panel failed (%s)\n%s", s.name, type(e).__name__, where)

    def _volume(self, s: Service, start: int, window: Traffic) -> dict[str, Any] | None:
        """Is there much more traffic than at this time on other days? On a sensitive path, on the failures of a
        sensitive path or in total, in that order.

        What is excepted, or known by its network, is taken out of the window and of the history alike. A
        known actor recognised by its User-Agent cannot be told apart in the history: it stays on both sides,
        and its own surge is not reported.
        """
        actors = self.actors_for(s, start)
        left_out = [*s.exceptions, *(Rule.of({"asn": a["asn"]}) for a in actors if a["asn"] and not a["ua"])]
        out = np.zeros(len(window.n), dtype=bool)
        for r in left_out:
            out |= window.mask(r)
        series = self.db.previous_volume(
            s.name, start, s.baseline_days, s.sensitive, minutes=s.window_minutes, leave_out=left_out
        )
        seen = window.filter_(~out)
        spike = engine.volume_spike(seen, s.sensitive, *series, s.thresholds)
        if spike and seen.known is not None and seen.known.any():
            others = seen.filter_(seen.known == 0)
            mask = others.condition("path", spike["path"]) if spike["path"] else np.ones(len(others.n), dtype=bool)
            counts = others.e4xx if spike["type"] == "errors" else others.n
            if int(counts[mask].sum()) <= spike["median"]:
                return None
        return spike

    @staticmethod
    def _volume_reason(spike: Mapping[str, Any]) -> str:
        factor = f"{spike['factor']:g}"
        if spike["type"] == "errors":
            return msg("volume_errors_path", path=spike["path"], factor=factor)
        if spike["path"]:
            return msg("volume_requests_path", path=spike["path"], factor=factor)
        return msg("volume_requests", factor=factor)

    def _context(self, s: Service, start: int, window: Traffic, res: Result) -> tuple[dict[str, Any], str]:
        """What whoever is going to decide needs, and the key to recognise the same thing on another service."""
        focus = res.rule or res.focus
        if window.known is not None:
            window = window.filter_(window.known == 0)
        group = window.filter_(window.mask(focus)) if focus else window
        if not group.total:
            return {}, ""
        tokens: Counter[str] = Counter()
        for ua, k in group.distribution("ua").items():
            tokens.update({t: k for t in set(str(ua).strip("|").split("|")) if t})
        asns = Counter({a: k for a, k in group.distribution("asn").items() if a})
        ips: set[str] = set() if group.ip is None else {x for x in group.ip.tolist() if x}
        paths: Counter[str] = Counter()
        statuses: Counter[int] = Counter()
        if group.full_path is not None and group.status is not None:
            for path, status, k in zip(group.full_path, group.status.tolist(), group.n.tolist(), strict=True):
                paths[mask_path(path)] += k
                statuses[status] += k
        conditions = focus.as_dict() if focus else {}
        context = {
            "asns": [
                {"asn": a, "requests": k, "name": network_of(a)[0], "crawler": network_of(a)[1]}
                for a, k in asns.most_common(5)
            ],
            "uas": [{"ua": u, "requests": k} for u, k in tokens.most_common(5)],
            "sample_paths": [r for r, _ in paths.most_common(10)],
            "statuses": [{"status": e, "requests": k} for e, k in statuses.most_common(5)],
            "ips": len(ips),
            "first_seen": self.db.first_seen(s.name, conditions) if conditions else None,
        }

        def dominant(field_name: str) -> str | int:
            if field_name in conditions:
                return conditions[field_name]
            distribution = group.distribution(field_name)
            value = max(distribution, key=lambda v: distribution[v], default="")
            return value if value and 2 * distribution[value] >= group.total else ""

        ja4, asn = dominant("ja4"), dominant("asn")
        return context, f"{ja4}|{asn}" if ja4 and asn else ""

    def _give_up_on_window(self, s: Service, start: int, e: WindowError, *, notify_pending: bool) -> bool:
        """A window that cannot be read in any way must not stop the following ones forever."""
        if self.db.fail_window(s.name, start) < WINDOW_ATTEMPTS:
            return False
        reason = msg("window_too_large") if e.cause == "volume" else msg("window_unreadable")
        log.error("%s: window %d, %s (%s)", s.name, start, reason, e)
        empty_one = WindowBuilder(self._norm[s.name]).traffic()
        since = start - self.cfg.silence_hours * 3600
        with self.db.transaction():
            self.db.save_window(
                s.name, start, empty_one, UNREADABLE, self._norm[s.name].fingerprint, minutes=s.window_minutes
            )
            if notify_pending:
                signature = f"{NOT_ANALYZED}:{e.cause}"
                if duplicate := self.db.duplicate(s.name, signature, since, start):
                    self.db.seen_again(duplicate, start)
                else:
                    data = {
                        "shifts": [],
                        "signals": {},
                        "measurements": {},
                        "cause": e.cause,
                        **coded("reason", reason),
                    }
                    urgency = 1 if e.cause == "volume" else 2
                    self.db.create_proposal(
                        s.name, start, NOT_ANALYZED, signature, None, data, tenant=s.tenant, priority=urgency
                    )
        return True

    def _set_aside_known(self, s: Service, t: Traffic, start: int) -> tuple[Traffic, list[str]]:
        """Removes what an open proposal already covers, so as not to notify twice and to see what lies underneath."""
        seen = []
        for p in self.db.active_rules(s.name, start):
            m = t.mask(p["rule"])
            if m.any():
                seen.append(p["id"])
                t = t.filter_(~m)
        return t, seen

    # --- apply in the WAF ----------------------------------------------------------

    def applier(self, waf: str, secret_env: str = "") -> Applier:
        """With the token of ``secret_env`` if set, and otherwise with the global one."""
        provider, global_cfg = APPLIERS[waf], self._global_section(waf)
        url = str(global_cfg.get("url", provider.url))
        token = self.env.get(secret_env, "") if secret_env else ""
        key = (waf, secret_env if token else "")
        if key not in self._appliers:
            token = token or self.env.get(str(global_cfg.get("secret_env", "")), "")
            if not token:
                public = msg("waf_token_missing", provider=provider.name)
                raise ConfigError(f"the {provider.name} token is missing: check [{waf}] secret_env", public=public)
            self._appliers[key] = provider.create(token, url)
        return self._appliers[key]

    def _global_section(self, waf: str) -> Mapping[str, Any]:
        """The configuration section that governs that WAF: today only [cloudflare] exists."""
        return self.cfg.cloudflare if waf == "cloudflare" else {}

    def options_for(self, p: Mapping[str, Any] | None, s: Service) -> Mapping[str, Any]:
        """The options of the WAF for this proposal: those of the service and, over them, the action a person
        chose for it. A chosen action the WAF of the service no longer offers counts for nothing."""
        action = ((p["data"].get("choice") or {}).get("action") if p else None) or ""
        if action and REGISTRY[s.waf].action(str(action)):
            return {**s.waf_options, "action": str(action)}
        return s.waf_options

    def why_not_apply(self, service: str, p: Mapping[str, Any] | None = None) -> str:
        """Empty if OAW can create rules in the WAF of that service; otherwise, the reason. With a proposal, for
        the action chosen for it."""
        s = self.cfg.services.get(service)
        if s is None:
            return msg("service_gone")
        options = self.options_for(p, s)
        if s.waf not in APPLIERS or not s.zone:
            names = " or ".join(a.name for a in APPLIERS.values())
            return msg("apply_needs_provider_and_domain", names=names)
        if not self._global_section(s.waf).get("allow_apply"):
            return msg("apply_disabled_server")
        if not s.allow_apply:
            return msg("apply_disabled_service")
        action = action_of(s.waf, options)
        if blocks(s.waf, options) and not s.allow_block:
            return msg("apply_blocks_not_allowed", action=action)
        if is_visible(s.waf, options) and not s.allow_visitor_impact:
            return msg("apply_visible_not_allowed", action=action)
        return ""

    def can_apply(self, service: str, p: Mapping[str, Any] | None = None) -> bool:
        return not self.why_not_apply(service, p)

    def dual_approval(self, service: str, p: Mapping[str, Any] | None = None) -> bool:
        """Whether whoever approves the rule cannot be the one creating it in the WAF. With a proposal, for the
        action chosen for it: one that visitors notice asks for two people as if the service had it set."""
        s = self.cfg.services.get(service)
        if s is None or s.waf not in APPLIERS:
            return False
        if s.dual_approval is not None:
            return s.dual_approval
        return is_visible(s.waf, self.options_for(p, s))

    def needs_second_person(self, p: Mapping[str, Any]) -> bool:
        """The service asks for it, the review panel advises against this rule, or it was asked and gave no opinion.
        The panel can hold a rule back, never approve one."""
        return self.dual_approval(p["service"], p) or review.advises_against(p) or review.gave_no_opinion(p)

    def why_second_person(self, p: Mapping[str, Any]) -> str:
        """What to tell who cannot create the rule alone."""
        if self.dual_approval(p["service"], p):
            return msg("apply_needs_second_person" if p["status"] == PENDING else "apply_by_another_person")
        return msg("panel_advises_against" if review.advises_against(p) else "panel_gave_no_opinion")

    @contextmanager
    def deciding(self, pid: str) -> Iterator[None]:
        """One decision at a time on a proposal, also between the server and the command line."""
        with DECISION_LOCKS.holding(pid):
            if self.cfg.database == ":memory:":
                yield
                return
            with across_processes(f"{self.cfg.database}.lock", int(pid, 16)):
                yield

    def approval_of(self, p: Mapping[str, Any]) -> dict[str, Any] | None:
        """What creating this rule would do today: an approval is only good for exactly this."""
        s = self.cfg.services.get(p["service"])
        rule = self.compile_rule(p) if s and p["rule"] else None
        if s is None or rule is None:
            return None
        shared = choices.shared_network(p)
        return {
            "waf": s.waf, "zone": s.zone, "action": rule.action, "expression": rule.body,
            "token": s.waf_secret_env, "dual_approval": self.needs_second_person(p),
            # only when there is one: an approval given before this was asked for is then no longer good
            **({"shared_network": shared["asn"]} if shared else {}),
        }  # fmt: skip

    def with_choice(
        self, p: Mapping[str, Any], alternative: int | None, waf_action: str | None, *, token: bool = False
    ) -> dict[str, Any]:
        """The proposal as it would be with one of its measured rules and an action of the WAF of its service.

        Nothing is written. The rule is named by its position among those the engine stored, the action by its
        name among those of the WAF: neither can carry anything a person typed. An action that blocks needs the
        permission of the service, as when the service asks for it. An API token may lower what is proposed,
        never raise it: no wider rule and no action with more impact than the one of the service.
        """
        s = self.cfg.services.get(p["service"])
        if s is None:
            raise OAWError(msg("service_gone"))
        if p["status"] != PENDING:
            raise OAWError(msg("choice_only_pending"))
        listed = choices.options({**p, "data": {k: v for k, v in p["data"].items() if k != "choice"}})
        if not listed:
            raise OAWError(msg("no_rule_to_approve"))
        index = 0 if alternative is None else alternative
        if type(index) is not int or not 0 <= index < len(listed):
            raise OAWError(msg("alternative_not_valid", maximum=len(listed) - 1))
        option, w = listed[index], REGISTRY[s.waf]
        default = w.action(action_of(s.waf, s.waf_options)) or w.actions[0]
        action = default if waf_action is None else w.action(waf_action)
        if action is None:
            raise OAWError(msg("waf_action_not_offered", options=", ".join(a.name for a in w.actions)))
        if action.blocks and not s.allow_block:
            raise OAWError(msg("block_needs_permission"))
        if token and (option.kind == "wider" or w.actions.index(action) > w.actions.index(default)):
            raise ForbiddenError(msg("token_cannot_raise_impact"))
        choice: dict[str, Any] = {}
        if index:
            if any(c not in s.allowed_conditions for c in option.rule.as_dict()):
                raise OAWError(msg("alternative_not_expressible"))
            choice |= {"alternative": index, "kind": option.kind, "rule": option.rule.as_dict(), **option.figures()}
        if action != default:
            choice["action"] = action.name
            choice["effect"] = "block" if action.blocks else "challenge" if action.visible else "log"
        data = {k: v for k, v in p["data"].items() if k != "choice"}
        out = {
            **p,
            "rule": option.rule,
            "proposed_rule": listed[0].rule,
            "data": data | ({"choice": choice} if choice else {}),
        }
        if index:
            try:
                self.compile_rule(out)
            except ConfigError as e:
                raise OAWError(msg("alternative_not_expressible")) from e
        return out

    def who(self, pid: str, action: str) -> str:
        """The last person who did that with the proposal."""
        return next((x["person"] for x in reversed(self.db.audit(pid)) if x["action"] == action), "")

    def approve(
        self,
        pid: str,
        person: str,
        reason: str,
        hours: int | None = None,
        *,
        apply: bool = False,
        ticket: str = "",
        alternative: int | None = None,
        waf_action: str | None = None,
        confirm_shared_network: bool = False,
        token: bool = False,
    ) -> int:
        """Approves a rule and, if asked, creates it in Cloudflare. Returns when it expires.

        ``alternative`` and ``waf_action`` choose among what the engine measured and the WAF offers (see
        ``with_choice``); without them it is the proposed rule with the action of the service. A rule that
        reaches a shared egress network is approved only with ``confirm_shared_network``, whoever asks and
        from wherever: the check is here, on the only path an approval has."""
        person = person.strip()
        with self.deciding(pid):
            self.db.expire_pending(int(time.time()) - PENDING_TTL)
            p = self.db.proposal(pid)
            expires = int(time.time()) + (hours or self.cfg.expiry_hours) * 3600
            if alternative is not None or waf_action is not None:
                p = self.with_choice(p, alternative, waf_action, token=token)
            if apply:
                if why := self.why_not_apply(p["service"], p):
                    raise OAWError(msg("apply_not_possible", why=str(why)), public=why)
                if review.is_running(p):
                    raise OAWError(msg("panel_still_running"))
                if p["status"] == PENDING and self.needs_second_person(p):
                    raise OAWError(self.why_second_person(p))
            # first it is written down who decided it, and then the WAF is touched
            not_created = not p["applied"] or p["applied"].get("pending")
            if apply and p["status"] == APPROVED and not_created:
                if p["expires"] <= time.time():
                    raise OAWError(msg("proposal_expired", id=pid))
                if self.needs_second_person(p) and person == self.who(pid, APPROVED):
                    raise OAWError(self.why_second_person(p))
                expires = p["expires"]  # it was already approved: only creating it is left
                if self.approval_of(p) != json.loads(p["approval"] or "null"):
                    self.db.invalidate(pid, person, msg("history_approval_outdated"))
                    raise OAWError(msg("approval_outdated"))
            else:
                choice = dict(p["data"].get("choice") or {}) if p["status"] == PENDING else {}
                shared = choices.shared_network(p) if p["status"] == PENDING else None
                if shared and token:
                    raise ForbiddenError(msg("token_cannot_confirm_shared"))
                if shared and not confirm_shared_network:
                    known = shared["matched_pct"] is not None
                    raise OAWError(msg(
                        "shared_network_unconfirmed" if known else "shared_network_unconfirmed_unknown",
                        asn=shared["asn"], name=shared["name"], **({"pct": shared["matched_pct"]} if known else {}),
                    ))  # fmt: skip
                if shared:
                    choice["shared_network"] = shared["asn"]
                told = {
                    k: choice[k] for k in ("alternative", "kind", "rule", "action", "shared_network") if k in choice
                }
                detail = {**({"ticket": ticket} if ticket else {}), **({"choice": told} if told else {})} or None
                approval = self.approval_of(p)
                with self.db.transaction():
                    if choice:
                        self.db.set_choice(pid, choice)
                    self.db.review(pid, APPROVED, person, reason, expires, approval=approval, detail=detail)
            if apply:
                self._create(self.db.proposal(pid), person)
        return expires

    def _create(self, p: Mapping[str, Any], person: str) -> None:
        """Writes down the intention before calling: if the response is lost, it is known that it may be in place."""
        pid, s, rule = p["id"], self.cfg.services[p["service"]], self.compile_rule(p)
        assert rule is not None  # noqa: S101 - review() does not let an alert without a rule be approved
        if p["applied"] and p["applied"].get("manual"):
            raise OAWError(msg("already_marked_applied", id=pid))
        cf = self.applier(s.waf, s.waf_secret_env)
        secret = {"secret": s.waf_secret_env} if s.waf_secret_env else {}
        attempt = {
            "pending": True, "waf": s.waf, "zone": s.zone, "since": int(time.time()), "person": person, **secret,
        }  # fmt: skip
        with self.db.transaction():
            self.db.set_applied(pid, attempt)
            self.db.note_event(pid, person, "applying", msg("history_creating"))
        description = f"OAW {pid} [inst:{self.db.instance()}]"
        if self._global_section(s.waf).get("description_names"):  # the description is visible in the client's WAF
            description += f", approved by {self.who(pid, APPROVED)}, applied by {person}"
        try:
            where = cf.apply_rule(s.zone, REF_PREFIX + pid, rule.body, rule.action, description[:200])
        except ExternalServiceError as e:
            if 400 <= e.status_code < 500 and e.status_code != 408:  # rejected: it was certainly not created
                with self.db.transaction():
                    self.db.set_applied(pid, None)
                    self.db.note_event(pid, person, "not_applied", public_message(e))
            else:
                log.error("rule %s: unknown whether it was created, it will be checked: %s", pid, e)
            raise
        # "secret" is needed to withdraw it even if the tenant is removed later
        self.db.mark_applied(pid, {**where, "waf": s.waf, **secret}, person)

    def _token_for(self, p: Mapping[str, Any]) -> str:
        secret = str((p["applied"] or {}).get("secret", ""))
        current = self.cfg.services.get(p["service"])
        if not self.env.get(secret) and current:
            secret = current.waf_secret_env
        return secret

    def withdraw_expired(self, failed: Container[str] = ()) -> int:
        """Removes from the WAF the expired or closed rules. What fails is retried on every cycle. Those in
        ``failed`` were already tried on this pass: they count, without asking the WAF again."""
        return sum(p["id"] in failed or not self.withdraw(p["id"]) for p in self.db.to_withdraw())

    def enforce_terms(self, now: int | None = None) -> set[str]:
        """Expires what is past its term and withdraws it from the WAF, before anything else on a pass and on
        starting. Nothing in the WAF carries the term: a rule approved for a day would otherwise outlive it by
        however long the history of another service takes to load. Returns the rules still in place."""
        t, failed = now or int(time.time()), set[str]()

        def withdraw_all() -> None:
            failed.update(p["id"] for p in self.db.to_withdraw() if not self.withdraw(p["id"]))

        self._isolated("expire the rules", lambda: self.db.expire_approved(t))
        self._isolated("withdraw the expired rules", withdraw_all)
        return failed

    def withdraw(self, pid: str) -> bool:
        """False if the rule should be removed and is still in place."""
        with self.deciding(pid):
            p = self.db.proposal(pid)
            where = p["applied"]
            # what was put by hand can only be removed by whoever put it
            if not where or where.get("manual") or p["status"] not in (EXPIRED, *CLOSED_BY_PERSON):
                return True
            # whoever closed it or asked for the withdrawal is who takes the rule out; a term that ran out, nobody
            asked = p["status"] if p["status"] in CLOSED_BY_PERSON else WITHDRAW_ASKED
            person = self.who(pid, asked) or "oaw"
            try:
                cf = self.applier(where.get("waf", "cloudflare"), self._token_for(p))
                if where.get("pending"):
                    ref = REF_PREFIX + pid
                    deployed_rule = next((r for r in cf.rules(where["zone"]) if r["ref"] == ref), None)
                    if deployed_rule is None:
                        if time.time() - where.get("since", 0) >= APPLY_GRACE:
                            with self.db.transaction():
                                self.db.set_applied(pid, None)
                                self.db.note_event(pid, "oaw", "not_applied", msg("history_never_created"))
                        return True
                    cf.withdraw(deployed_rule)
                else:
                    cf.withdraw(where)
            except OAWError as e:
                self.db.set_applied(pid, {**where, "error": public_message(e)[:300]})
                log.error("rule %s is still in the WAF: %s", pid, e)
                return False
            late = int(time.time()) - p["expires"] if p["status"] == EXPIRED and p["expires"] else 0
            if late <= LATE_WITHDRAWAL:
                self.db.mark_applied(pid, None, person, msg("history_withdrawn"))
            else:  # nobody was protected by mistake in silence: whoever runs the server learns for how long
                tenant = p["tenant"] if self.cfg.soc else ""
                with self.db.transaction():
                    self.db.mark_applied(pid, None, person, msg("history_withdrawn_late", late=_span(late)))
                    notice = msg("notice_rule_withdrawn_late", service=p["service"], id=pid, late=_span(late))
                    self.db.add_notice(tenant, item(notice))
                log.warning("%s: rule %s outlived its term by %s", p["service"], pid, _span(late))
            log.info("%s: rule %s removed from the WAF", p["service"], pid)
            return True

    def _zones(self) -> dict[tuple[str, str], str]:
        """Every zone OAW writes in or has a rule in, with the variable of the token that reaches it."""
        zones: dict[tuple[str, str], str] = {}
        for s in self.cfg.services.values():
            if s.waf in APPLIERS and s.zone and s.allow_apply and self._global_section(s.waf).get("allow_apply"):
                zones.setdefault((s.waf, s.zone), s.waf_secret_env)
        for p in self.db.with_applied():
            if zone := p["applied"].get("zone"):
                zones.setdefault((p["applied"].get("waf", "cloudflare"), zone), self._token_for(p))
        return zones

    def reconcile(self) -> int:
        """Compares what is in the WAF with what the database says. Returns in how many zones it could not."""
        failures = 0
        for (waf, zone), secret in self._zones().items():
            try:
                self._reconcile_zone(waf, zone, secret)
            except OAWError as e:
                failures += 1
                log.error("could not check the rules of zone %s: %s", zone, e)
        return failures

    def _reconcile_zone(self, waf: str, zone: str, secret: str) -> None:
        cf, seen = self.applier(waf, secret), set()
        for r in cf.rules(zone):
            if not r["ref"].startswith(REF_PREFIX):
                continue
            pid = r["ref"].removeprefix(REF_PREFIX)
            seen.add(pid)
            with self.deciding(pid):
                self._reconcile(cf, pid, {**r, "waf": waf, "zone": zone}, secret)
        for key, found in self.db.settings_like(UNKNOWN_RULE).items():
            x = json.loads(found)
            if (x["waf"], x["zone"]) == (waf, zone) and key.removeprefix(UNKNOWN_RULE) not in seen:
                self.db.remove_setting(key)  # somebody removed it, here or in the WAF
        for p in self.db.with_applied():
            if p["applied"].get("zone") != zone or not p["applied"].get("pending") or p["id"] in seen:
                continue
            with self.deciding(p["id"]):
                where = self.db.proposal(p["id"])["applied"] or {}
                if where.get("pending") and time.time() - where.get("since", 0) >= APPLY_GRACE:
                    with self.db.transaction():
                        self.db.set_applied(p["id"], None)
                        self.db.note_event(p["id"], "oaw", "not_applied", msg("history_never_created"))

    def _reconcile(self, cf: Applier, pid: str, r: Mapping[str, str], secret: str) -> None:
        try:
            p = self.db.proposal(pid)
        except NotFoundError:
            # another installation may write in the same zone: what does not carry our own mark is not ours
            if f"[inst:{self.db.instance()}]" in r["description"]:
                self._unknown_rule(pid, r)
            else:
                log.warning("rule %s in the WAF does not belong to this installation: left alone", pid)
            return
        where = p["applied"]
        if p["status"] == APPROVED:
            if not where or where.get("pending"):
                deployed_rule = {k: v for k, v in r.items() if k not in ("ref", "description")}
                if secret:
                    deployed_rule["secret"] = secret
                person = (where or {}).get("person") or "oaw"
                self.db.mark_applied(pid, deployed_rule, person, msg("history_confirmed"))
            return
        cf.withdraw(r)
        self.db.mark_applied(pid, None, "oaw", msg("history_should_not_be_there"))

    def _unknown_rule(self, pid: str, r: Mapping[str, str]) -> None:
        """A rule with our mark and no alert behind it is never deleted on sight. After restoring a backup, or
        with a copy of the database pointed at the same zones, it is live protection that people approved and
        this database has merely not heard of. It is written down, whoever runs the server is told once, and
        removing it takes a person (``remove_unknown_rule``)."""
        key = UNKNOWN_RULE + pid
        if self.db.setting(key):
            return
        found = {"waf": r["waf"], "zone": r["zone"], "since": int(time.time()), "description": r["description"][:200]}
        name = REGISTRY[r["waf"]].name if r["waf"] in REGISTRY else r["waf"]
        with self.db.transaction():
            self.db.set_setting(key, json.dumps(found, ensure_ascii=False))
            self.db.audit_admin("oaw", "rule_unknown", f"rule:{pid}", {k: found[k] for k in ("waf", "zone")})
            self.db.add_notice("", item(msg("notice_rule_unknown", id=pid, zone=r["zone"], waf=name)))
        log.warning(
            "rule %s in zone %s is not in this database: left in place, see 'oaw unknown-rules'", pid, r["zone"]
        )

    def unknown_rules(self) -> list[dict[str, Any]]:
        """Rules the last check found in a WAF with our mark and no alert in this database."""
        found = self.db.settings_like(UNKNOWN_RULE).items()
        return [{"id": k.removeprefix(UNKNOWN_RULE), **json.loads(v)} for k, v in found]

    def remove_unknown_rule(self, pid: str, person: str) -> None:
        """Deletes from the WAF one of ``unknown_rules``, because a person says so. It is looked up again first:
        what has an alert by now, or is no longer there, is not touched."""
        found = next((x for x in self.unknown_rules() if x["id"] == pid), None)
        if found is None:
            raise NotFoundError(f"rule {pid} is not among those found without an alert: see 'oaw unknown-rules'")
        waf, zone = found["waf"], found["zone"]
        with self.deciding(pid):
            try:
                self.db.proposal(pid)
            except NotFoundError:
                pass
            else:
                raise OAWError(f"rule {pid} has an alert in this database now: decide on the alert instead")
            cf = self.applier(waf, self._zones().get((waf, zone), ""))
            mark = f"[inst:{self.db.instance()}]"
            removed = 0
            for r in cf.rules(zone):
                if r["ref"] == REF_PREFIX + pid and mark in r["description"]:
                    cf.withdraw(r)
                    removed += 1
                    log.warning("rule %s removed from zone %s by %s", pid, zone, person)
            if not removed:
                raise OAWError(
                    f"rule {pid}: nothing was removed, the WAF no longer has it with this installation's mark"
                )
            with self.db.transaction():
                self.db.remove_setting(UNKNOWN_RULE + pid)
                self.db.audit_admin(person, "rule_unknown_removed", f"rule:{pid}", {"waf": waf, "zone": zone})

    # --- user decisions (SOC mode) -------------------------------------------------

    def _decidable(self, user: User, pid: str) -> dict[str, Any]:
        p = self.db.proposal(pid, user.visible_tenants())
        if not user.can("decide", p["tenant"]):
            raise ForbiddenError(f"{user.name} cannot decide on the proposals of {p['tenant']}")
        return p

    def decide(
        self, user: User, pid: str, action: str, reason: str, *, ticket: str = "", alternative: int | None = None,
        waf_action: str | None = None, confirm_shared_network: bool = False,
    ) -> int | None:  # fmt: skip
        """One of ``PROPOSAL_ACTIONS``. Returns when it expires if approved."""
        self._decidable(user, pid)
        with self.deciding(pid):  # what the check below sees is what the decision finds
            self.keep_token_off_the_waf(user, pid, action)
            return self.resolve(
                pid, action, user.name, reason, ticket=ticket, alternative=alternative, waf_action=waf_action,
                confirm_shared_network=confirm_shared_network, token=bool(user.token),
            )  # fmt: skip

    def keep_token_off_the_waf(self, user: User, pid: str, action: str) -> None:
        """An API token never makes this program call a WAF: it does not create a rule, whatever the server and the
        service allow to people, and it does not close an alert whose rule OAW would then withdraw. A stolen token
        can therefore neither put a rule in front of a site nor take one away. Approving stays: it is written down
        and a person creates the rule. Inside ``deciding``."""
        if not user.token:
            return
        if action == "apply":
            raise ForbiddenError(msg("token_cannot_apply"))
        if action == "withdraw":
            raise ForbiddenError(msg("token_cannot_withdraw"))
        where = self.db.proposal(pid)["applied"]
        if action in ("reject", "legitimate", "handled_elsewhere") and where and not where.get("manual"):
            raise ForbiddenError(msg("token_cannot_withdraw"))

    def resolve(
        self, pid: str, action: str, person: str, reason: str = "", hours: int | None = None, *, ticket: str = "",
        alternative: int | None = None, waf_action: str | None = None, confirm_shared_network: bool = False,
        token: bool = False,
    ) -> int | None:  # fmt: skip
        """The only path for a decision, whether it comes from the web, the panel or the command line."""
        if action not in ("approve", "apply") and (alternative is not None or waf_action is not None):
            raise OAWError(msg("choice_only_pending"))
        statuses = {"reject": REJECTED, "legitimate": LEGITIMATE, "handled_elsewhere": HANDLED_ELSEWHERE}
        ticket = ticket.strip()
        if len(ticket) > 100 or not ticket.isprintable():
            raise OAWError(msg("ticket_not_valid"))
        if action in ("approve", "apply") and not reason.strip():
            raise OAWError(msg("reason_required"))
        if action in ("approve", "apply", "mark_applied"):
            self._require_destination(pid)
        if action == "withdraw":
            self._withdraw_now(pid, person.strip(), reason.strip())
            return None
        if action in statuses:
            with self.deciding(pid):
                self.db.review(pid, statuses[action], person, reason)
            self.withdraw(pid)
            return None
        if action in ("mark_applied", "mark_withdrawn"):
            with self.deciding(pid), self.db.transaction():
                self._mark_manually(pid, action == "mark_applied", person.strip(), reason.strip(), ticket)
            return None
        if action not in ("approve", "apply"):
            raise OAWError("unknown action")
        return self.approve(
            pid, person, reason, hours, apply=action == "apply", ticket=ticket, alternative=alternative,
            waf_action=waf_action, confirm_shared_network=confirm_shared_network, token=token,
        )  # fmt: skip

    def _withdraw_now(self, pid: str, person: str, reason: str) -> None:
        """A person takes out of the WAF a rule OAW created there, without saying what the traffic was: the approval
        ends now, and the alert can still be closed as one thing or the other. If the WAF does not answer, the rule
        stays listed and every pass tries again, as with any other rule whose term is over."""
        if not person:
            raise OAWError("the person reviewing the proposal must be given")
        if not reason:
            raise OAWError(msg("write_reason"))
        with self.deciding(pid):
            with self.db.transaction():
                p = self.db.proposal(pid)
                where = p["applied"]
                if p["status"] != APPROVED or not where or where.get("manual") or where.get("pending"):
                    raise OAWError(msg("nothing_to_withdraw"))
                self.db.note_event(pid, person, WITHDRAW_ASKED, reason)
                self.db.expire_now(pid)
            self.withdraw(pid)

    def _require_destination(self, pid: str) -> None:
        """In a SOC whoever creates the rule may not be whoever set the service up: nothing is approved
        without saying exactly where it goes."""
        p = self.db.proposal(pid)
        if not self.cfg.soc or p["service"] not in self.cfg.services or not p["rule"]:
            return
        block = self.deploy_to(p)
        if block["missing"]:
            names = labels(block["waf"])
            raise OAWError(msg("target_incomplete", fields=", ".join(names.get(k, k) for k in block["missing"])))

    def _mark_manually(self, pid: str, deployed_rule: bool, person: str, reason: str, ticket: str = "") -> None:
        """For the WAFs OAW does not write to: someone says they have added or removed the rule."""
        if not person:
            raise OAWError("the person reviewing the proposal must be given")
        p = self.db.proposal(pid)
        where = p["applied"]
        if deployed_rule:
            if p["status"] != APPROVED or where:
                public = msg("mark_applied_only_approved")
                raise OAWError(public)
            where = {"manual": True, "since": int(time.time()), "person": person}
            detail = {"ticket": ticket} if ticket else None
            self.db.mark_applied(pid, where, person, reason or msg("history_added_manually"), detail=detail)
            return
        if not where or not where.get("manual"):
            raise OAWError(msg("mark_withdrawn_only_manual"))
        self.db.mark_applied(pid, None, person, reason or msg("history_removed_manually"))
        if (
            p["status"] == APPROVED
        ):  # it is no longer in place: it is taken as expired, without telling anyone to remove it
            self.db.expire_now(pid)

    def assign(self, user: User, pid: str, assignee_user: User | None) -> None:
        p = self._decidable(user, pid)
        if assignee_user and not assignee_user.can("decide", p["tenant"]):
            raise OAWError(f"{assignee_user.name} cannot decide on the proposals of {p['tenant']}")
        self.db.assign(pid, assignee_user.name if assignee_user else None, user.name)

    def comment(self, user: User, pid: str, text: str) -> None:
        self._decidable(user, pid)
        if not text.strip() or len(text) > MAX_NOTE:
            raise OAWError(msg("note_length", maximum=MAX_NOTE))
        self.db.add_note(pid, user.name, text.strip())

    # --- notifications -------------------------------------------------------------

    def compile_rule(self, p: Mapping[str, Any], waf: str | None = None) -> CompiledRule | None:
        if not p["rule"]:
            return None
        s = self.cfg.services.get(p["service"])
        if s is None and waf is None:
            raise OAWError(
                f"service {p['service']} is no longer in the configuration, give --waf",
                public=msg("service_gone_no_rule", service=p["service"]),
            )
        destination = waf or (s.waf if s else "")
        return compile_rule(
            p["rule"], destination, name=f"oaw-{p['id']}", hours=self.cfg.expiry_hours,
            options=self.options_for(p, s) if s and destination == s.waf else None,
            end=datetime.fromtimestamp(p["expires"], UTC) if p["expires"] else None,
            target=s.target if s and destination == s.waf else None,
        )  # fmt: skip

    def deploy_to(self, p: Mapping[str, Any], client: str = "", waf: str | None = None) -> dict[str, Any]:
        """Where the rule of this proposal has to be deployed, by whom, with what effect and until when."""
        s = self.cfg.services.get(p["service"])
        kind = waf or (s.waf if s else "")
        own = s if s and s.waf == kind else None
        return deploy_block(
            client=client or self.cfg.tenant_names.get(p["tenant"], "" if p["tenant"] == "local" else p["tenant"]),
            domain=(s.domain if s else "") or p["service"].rpartition("/")[2],
            waf=kind, waf_name=REGISTRY[kind].name if kind in REGISTRY else "",
            zone=own.zone if own else "", target=own.target if own else {},
            action=action_of(kind, self.options_for(p, own) if own else {}) if kind in REGISTRY else "",
            direct=bool(own) and self.can_apply(p["service"], p), proposal=p, hours=self.cfg.expiry_hours,
        )  # fmt: skip

    def _channels_for(self, tenant: str) -> list[tuple[str, Channel | str]]:
        """The global ones and the tenant's own, each with its key; the one that cannot be created, with the reason."""
        out: list[tuple[str, Channel | str]] = []
        for cfg, channel in zip(self.cfg.notifications or [{"type": "console"}], self.channels, strict=True):
            out.append((channel_key("global", cfg), channel))
        if not self.console:
            out = [(key, channel) for key, channel in out if not isinstance(channel, ConsoleChannel)]
        for cfg in self.cfg.tenant_notifications.get(tenant, []):
            if cfg.get("type") == "console" and not self.console:
                continue
            try:
                out.append(
                    (channel_key("tenant", cfg), create_channels([cfg], self.env, self.network, self.cfg.mail())[0])
                )
            except OAWError as e:
                out.append((channel_key("tenant", cfg), public_message(e)))
            except (OSError, ValueError) as e:
                out.append((channel_key("tenant", cfg), msg("configuration_not_valid", kind=type(e).__name__)))
        return out

    def _wants(self, tenant: str, key: str, event: str) -> bool:
        """Whether the channel of that key asks for the event. One the configuration says nothing about gets what
        every channel got before there was a choice."""
        scoped = [("global", c) for c in self.cfg.notifications or [{"type": "console"}]]
        scoped += [("tenant", c) for c in self.cfg.tenant_notifications.get(tenant, [])]
        cfg: Mapping[str, Any] = next((c for scope, c in scoped if channel_key(scope, c) == key), {})
        return event in subscription(cfg)

    def _delivery(self, *parts: object) -> str:
        """The identifier a receiver deduplicates on: this installation, the event and the channel."""
        return delivery_id(self.db.instance(), *parts)

    def _deliver(self, p: Mapping[str, Any], down_channels: set[tuple[str, str]]) -> bool:
        """Sends to the channels that have not received it yet. True if all of them have it."""
        if p["status"] in CLOSED_BY_PERSON:  # a person has already seen it: notifying now only confuses
            return True
        done_items, complete = self.db.delivered(p["id"]), True
        try:
            # also if it was approved before it could be notified: the message is still that of a rule
            rule = self.compile_rule(p) if p["status"] != EXPIRED else None
        except OAWError as e:
            log.error("notification %s not sent, will retry: %s", p["id"], e)
            return False
        message = self._message(p)
        event = event_of(message)
        for key, channel in self._channels_for(p["tenant"]):
            if key in done_items or not self._wants(p["tenant"], key, event):
                continue
            broken = isinstance(channel, str)
            if (p["tenant"], key) in down_channels or (
                not broken and self.db.backing_off(p["tenant"], key, int(time.time()))
            ):
                complete = False
                continue
            told = {**message, "delivery": self._delivery("alert", p["id"], event, p["reminders"], key)}
            error = channel if isinstance(channel, str) else _send(channel, told, rule)
            if error:
                complete = False
                down_channels.add(
                    (p["tenant"], key)
                )  # a channel that is down is not tried with every pending notification
                self.db.record_notification_failure(p["tenant"], key, error)
                log.error("notification %s not sent through %s, will retry: %s", p["id"], key, error)
            else:
                with self.db.transaction():
                    if self._phase(self.db.proposal(p["id"])) == self._phase(p):
                        self.db.mark_delivered(p["id"], key)
                    self.db.clear_notification_failure(p["tenant"], key)
        return complete

    def _message(self, p: Mapping[str, Any]) -> dict[str, Any]:
        """The proposal with what only a notification needs."""
        out = {**p, "deploy_to": self.deploy_to(p), "language": self.language_of(p["tenant"])}
        out["brief"] = brief_of(p, out["language"])
        if not self.decide_hint:
            out["no_hint"] = True
        if self.cfg.soc:
            out["console"] = True  # on a server nobody decides from a command line
        if self.cfg.soc and self.cfg.public_url:
            out["link"] = f"{self.cfg.public_url}/#alert/{p['id']}"
        where = p["applied"] or {}
        if p["status"] == EXPIRED and where.get("manual") and where.get("reminded"):
            out["withdraw_due"] = True
        return out

    @staticmethod
    def _phase(p: Mapping[str, Any]) -> tuple[bool, int]:
        """Changes when there is a new notification to give about the same proposal."""
        return p["status"] == EXPIRED, p["reminders"]

    def notify_pending(self) -> int:
        """Sends what is pending. What fails is retried, only on the channel that failed."""
        failures, down_channels = self._send_notices(), set[tuple[str, str]]()
        gone: dict[str, list[dict[str, Any]]] = {}
        for p in self.db.unnotified():
            if p["service"] not in self.cfg.services:
                if p["service"] in self.cfg.errors:
                    continue  # still configured, only broken: it waits, and the health says which service fails
                if p["status"] in (PENDING, APPROVED):
                    # an alert cannot be explained without its service. An expired rule can, and has to be
                    gone.setdefault(p["service"], []).append(p)
                    continue
            try:
                complete = self._deliver(p, down_channels)
                if complete:
                    with self.db.transaction():
                        if self._phase(self.db.proposal(p["id"])) == self._phase(p):
                            self.db.mark_notified(p["id"])
            except Exception as e:  # a notification that cannot be prepared does not stop the others
                where = "".join(traceback.format_tb(e.__traceback__))
                log.error("notification %s: unexpected failure (%s)\n%s", p["id"], log_detail(e), where)
                complete = False
            failures += not complete
        for name, orphans in gone.items():
            self._surface_orphans(name, orphans)
        return failures + self._send_events(down_channels)

    def _send_events(self, down_channels: set[tuple[str, str]]) -> int:
        """What happened to alerts after they were told (``LIFECYCLE_EVENTS``), from the outbox to the channels that
        ask for it. After the alerts themselves, so a channel that takes both hears of an alert before it hears of
        its approval. Returns how many could not be sent."""
        now, failures = int(time.time()), 0
        for gone in self.db.drop_old_events(now - OUTBOX_TTL):
            kind = gone["channel"].split(":")[1] if gone["channel"] else "any"
            notice = msg("notice_events_dropped", count=gone["n"], channel=kind, days=OUTBOX_TTL // DAY)
            self.db.add_notice(gone["tenant"] if self.cfg.soc else "", item(notice))
            log.warning(
                "%d events for %s dropped undelivered after %d days",
                gone["n"],
                gone["channel"] or "?",
                OUTBOX_TTL // DAY,
            )
        channels: dict[str, dict[str, Channel | str]] = {}

        def of(tenant: str) -> dict[str, Channel | str]:
            if tenant not in channels:
                channels[tenant] = dict(self._channels_for(tenant))
            return channels[tenant]

        for e in self.db.unrouted_events():
            tenant = e["tenant"]
            self.db.route_event(e["id"], [key for key in of(tenant) if self._wants(tenant, key, e["event"])])
        spent: dict[tuple[str, str], float] = {}
        orphaned: dict[tuple[str, str], int] = {}
        for e in self.db.due_events(now):
            tenant, key = e["tenant"], e["channel"]
            channel = of(tenant).get(key)
            if channel is None:  # changed or removed: what waited for it is counted and said, not lost in silence
                orphaned[tenant, key] = orphaned.get((tenant, key), 0) + 1
            if channel is None or not self._wants(tenant, key, e["event"]):
                self.db.remove_event(e["id"])  # the channel is gone, or no longer asks for it: nothing to deliver
                continue
            if (tenant, key) in down_channels:  # what the channel missed goes in order once it answers
                failures += 1
                continue
            if spent.get((tenant, key), 0.0) > CHANNEL_BUDGET:  # a slow channel waits for the next pass
                continue
            if not e["due"] or (not isinstance(channel, str) and self.db.backing_off(tenant, key, now)):
                down_channels.add((tenant, key))
                failures += 1
                continue
            started = time.monotonic()
            try:
                error = channel if isinstance(channel, str) else self._send_event(channel, e, key)
            except NotFoundError:
                self.db.remove_event(e["id"])  # its alert was erased: there is nothing left to tell
                continue
            except OAWError as x:
                error = public_message(x)
            except Exception as x:  # one event that cannot be prepared does not stop the others
                where = "".join(traceback.format_tb(x.__traceback__))
                log.error(
                    "event %s of %s: unexpected failure (%s)\n%s", e["event"], e["proposal"], log_detail(x), where
                )
                error = msg("unexpected_failure", kind=type(x).__name__)
            spent[tenant, key] = spent.get((tenant, key), 0.0) + time.monotonic() - started
            if error:
                failures += 1
                down_channels.add((tenant, key))
                with self.db.transaction():
                    self.db.event_failed(e["id"], error, now)
                    self.db.record_notification_failure(tenant, key, error)
                log.error("%s of %s not sent through %s, will retry: %s", e["event"], e["proposal"], key, error)
            else:
                with self.db.transaction():
                    self.db.remove_event(e["id"])
                    self.db.clear_notification_failure(tenant, key)
        for (tenant, key), count in orphaned.items():
            kind = key.split(":")[1]
            notice = msg("notice_events_orphaned", count=count, channel=kind)
            self.db.add_notice(tenant if self.cfg.soc else "", item(notice))
            log.warning("%d events for %s dropped: the channel was changed or removed", count, key)
        return failures

    def _send_event(self, channel: Channel, e: Mapping[str, Any], key: str) -> str:
        """The alert as it is now, told as what happened to it then: the status and the term are those of the
        moment of the event. Returns the error, or "" if it went well."""
        assert e["event"] in LIFECYCLE_EVENTS  # noqa: S101 - nothing else is written to the outbox
        p, then = self.db.proposal(e["proposal"]), e["data"]
        p = {**p, **{k: then[k] for k in ("status", "expires") if k in then}}
        # the rule as text only while it is, or is about to be, in force: as in "rule.expired", not once it is over
        with_rule = (
            e["event"] in ("alert.reviewed", "alert.approved", "rule.applied") and p["service"] in self.cfg.services
        )
        rule = None
        if with_rule:
            try:
                rule = self.compile_rule(p)
            except OAWError as x:  # it no longer compiles: the event is told without it, not held for a week
                log.warning("%s of %s told without its rule: %s", e["event"], e["proposal"], x)
        message = {
            **self._message(p), "event": e["event"], "event_data": {k: then[k] for k in ("how", "by") if k in then},
            "delivery": self._delivery("event", e["uid"], key),
        }  # fmt: skip
        message.pop("withdraw_due", None)
        return _send(channel, message, rule)

    def _surface_orphans(self, name: str, orphans: list[dict[str, Any]]) -> None:
        """Alerts of a service that is no longer configured are not left waiting for ever, which kept the health
        bad for as long as retention lasts, nor dropped in silence: each one records why it was not notified and
        whoever runs the server gets one notice for them all."""
        ids = ", ".join(p["id"] for p in orphans[:10]) + (", ..." if len(orphans) > 10 else "")
        tenant = orphans[0]["tenant"] if self.cfg.soc else ""
        with self.db.transaction():
            for p in orphans:
                if self._phase(self.db.proposal(p["id"])) == self._phase(p):
                    self.db.note_event(p["id"], "oaw", "not_notified", msg("history_service_gone"))
                    self.db.mark_notified(p["id"])
            self.db.add_notice(
                tenant, item(msg("notice_alerts_not_notified", service=name, count=len(orphans), ids=ids))
            )
        log.warning("%s is no longer configured: %d alerts not notified (%s)", name, len(orphans), ids)

    def _send_notices(self) -> int:
        """What concerns whoever runs the server, to the global channels only."""
        failures = 0
        for n in self.db.unsent_notices():
            key, complete = f"notice:{n['id']}", True
            done_items = self.db.delivered(key)
            title = f"[Open Autonomous WAF] {n['tenant'] or 'server'}"
            for channel_id, channel in self._channels_for(""):
                if channel_id in done_items or not self._wants("", channel_id, "notice"):
                    continue
                if isinstance(channel, str) or self.db.backing_off("", channel_id, int(time.time())):
                    complete = False
                    continue
                try:
                    # what leaves the machine carries an identifier; the console has nobody to deduplicate for
                    mark = (
                        () if isinstance(channel, ConsoleChannel) else (self._delivery("notice", n["id"], channel_id),)
                    )
                    channel.notice(title, [n["message"]["message"]], *mark)
                except (OAWError, OSError, ValueError) as e:
                    complete = False
                    why = public_message(e) if isinstance(e, OAWError) else type(e).__name__
                    self.db.record_notification_failure("", channel_id, why)
                    log.error("notice not sent through %s, will retry: %s", channel_id, why)
                else:
                    with self.db.transaction():
                        self.db.mark_delivered(key, channel_id)
                        self.db.clear_notification_failure("", channel_id)
            if complete:
                self.db.mark_notice_sent(n["id"])
            failures += not complete
        return failures

    def check_health(self, now: int, behind: Mapping[str, str]) -> None:
        """Says when a service stops being watched properly, and when it is back. ``behind`` maps each one
        that is not fine to why."""
        for name in self.cfg.services.keys() | behind.keys():
            state, key = behind.get(name, ""), f"service_state:{name}"
            before, _, since = self.db.setting(key).partition("|")
            if state == before or (since and now - int(since) < 3600):  # at most one notice an hour
                continue
            if not before and not state:
                continue
            tenant = name.partition("/")[0] if self.cfg.soc else ""
            code = {"error": "notice_service_error", "behind": "notice_service_behind", "": "notice_service_back"}[
                state
            ]
            with self.db.transaction():
                self.db.add_notice(tenant, item(msg(code, service=name)))
                self.db.set_setting(key, f"{state}|{now}")

    def forward_audit(self) -> None:
        """Copies to the SIEM what has been written since the last time, if configured."""
        if self.cfg.audit:
            Forwarder(self.cfg.audit, self.env).send(self.db)

    # --- cycle ---------------------------------------------------------------------

    def _failure(self, name: str, e: Exception) -> None:
        if isinstance(e, OAWError):
            self.errors[name] = public_message(e)
            log.error("%s: %s", name, e)
        else:  # without the exception message: it may carry a header with its secret inside
            self.errors[name] = msg("unexpected_failure", kind=type(e).__name__)
            where = "".join(traceback.format_tb(e.__traceback__))
            log.error("%s: unexpected failure (%s)\n%s", name, log_detail(e), where)

    def _succeeded(self, name: str) -> None:
        self.errors.pop(name, None)
        self._wait.pop(name, None)

    def _failed(self, name: str, e: Exception) -> None:
        self._failure(name, e)
        if not isinstance(e, WindowError):  # there the source answers and the attempts have to be reached
            consecutive = self._wait.get(name, (0, 0.0))[0] + 1
            pause = min(3_600, 60 * 2 ** min(10, consecutive - 2)) if consecutive > 1 else 0
            self._wait[name] = consecutive, time.monotonic() + pause

    # --- several services at once --------------------------------------------------

    def _borrow(self) -> tuple[int, Core]:
        """A core with its own database connection, for one thread."""
        while True:
            try:
                generation, c = self._idle.get_nowait()
            except queue.Empty:
                store = Store(self.cfg.database, shareable=True)
                try:
                    c = Core(self.cfg, self.env, store=store, console=self.console)
                except BaseException:
                    store.close()
                    raise
                c.errors, c._wait, c.should_stop = self.errors, self._wait, lambda: self.should_stop()
                c.fill_gaps = self.fill_gaps
                return self._generation, c
            if generation == self._generation:
                return generation, c
            c.db.close()

    def _close_idle(self) -> None:
        while True:
            try:
                self._idle.get_nowait()[1].db.close()
            except queue.Empty:
                return

    def _turn(self, s: Service, t: int, started_at: dict[str, float]) -> None:
        started_at[s.name] = time.monotonic()
        generation, c = self._borrow()
        try:
            c._watch(s, t)
        finally:
            with self._idle_guard:
                keep = generation == self._generation and not self._closed.is_set()
                if keep:
                    self._idle.put((generation, c))
            if not keep:
                c.db.close()

    def _in_parallel(self, services: Iterable[Service], t: int, heartbeat: Callable[[], None]) -> int:
        """Each service in a thread, without waiting too long for one that does not answer.

        The one that overruns its time is left to finish apart and is not launched again until it ends.
        """
        if self._threads is None:
            self._threads = ThreadPoolExecutor(self.workers, "oaw")
            self._closed.clear()
        failures, started_at = 0, dict[str, float]()
        pending: dict[Future[None], str] = {}
        for s in services:
            prior = self._running.get(s.name)
            if prior is not None and not prior.done():
                failures += 1
                continue
            future = self._threads.submit(self._turn, s, t, started_at)
            self._running[s.name] = future
            pending[future] = s.name
        deadline = self.cfg.service_timeout_seconds
        stuck = 0
        while pending:
            heartbeat()
            done_items, _ = wait(pending, timeout=min(1.0, deadline), return_when=FIRST_COMPLETED)
            for f in done_items:
                name = pending.pop(f)
                error = f.exception()
                if error is None:
                    self._succeeded(name)
                elif isinstance(error, Exception):
                    failures += 1
                    self._failed(name, error)
                else:
                    raise error
            now = time.monotonic()
            for f, name in list(pending.items()):
                # "_watch" already stops when its time runs out: the margin is for the read that may be halfway
                if name in started_at and now - started_at[name] > deadline * 1.5:
                    del pending[f]
                    failures, stuck = failures + 1, stuck + 1
                    self._failed(name, SourceError(msg("service_timeout")))
            if stuck >= self.workers:  # no free thread left: the rest, on the next pass
                for f in [f for f in pending if f.cancel()]:
                    del pending[f]
                    failures += 1
        return failures

    def shutdown_workers(self) -> None:
        """Closes the threads and their connections. It does not wait for those still reading."""
        with self._idle_guard:
            self._closed.set()
        if self._threads is not None:
            self._threads.shutdown(wait=False, cancel_futures=True)
            self._threads = None
        self._close_idle()

    def _watch(self, s: Service, t: int) -> None:
        """The pending windows of one service, without going over its time."""
        limit = time.monotonic() + self.cfg.service_timeout_seconds
        self.db.stamp_grouping(s.name, self._norm[s.name].fingerprint, s.window_minutes)
        if self.fill_gaps and self.gap(s, t):
            # first the hole left by a long stop: analyzing something newer would hide it for good
            previous = self.should_stop
            self.should_stop = lambda: previous() or time.monotonic() > limit
            try:
                self.fill_gap(s, t)
            finally:
                self.should_stop = previous
            if self.gap(s, t):
                return
        for start in self.pending(s, t):
            if self.should_stop():
                return
            if time.monotonic() > limit:
                log.warning("%s: its time on this pass is over, continues on the next one", s.name)
                return
            try:
                decision, pid = self.process(s, start)
            except WindowError as e:
                if not self._give_up_on_window(s, start, e, notify_pending=True):
                    raise
                continue
            log.info("%s: window %d, %s%s", s.name, start, decision, f" ({pid})" if pid else "")

    @staticmethod
    def _isolated(what: str, func: Callable[[], object]) -> int:
        """Each task at the end of the cycle is done even if another fails. Returns the failures."""
        try:
            r = func()
        except Exception as e:
            detail = str(e) if isinstance(e, OAWError) else log_detail(e)
            where = "".join(traceback.format_tb(e.__traceback__))
            log.error("could not %s: %s\n%s", what, detail, where)
            return 1
        return r if isinstance(r, int) else 0

    def cycle(
        self,
        now: int | None = None,
        exclude: Container[str] = (),
        *,
        notify: bool = True,
        heartbeat: Callable[[], None] = lambda: None,
        still_in_waf: set[str] | None = None,
    ) -> int:
        """One pass over all the services. Returns how many things failed. ``still_in_waf`` is what
        ``enforce_terms`` returned if the caller has just run it."""
        t = now or int(time.time())
        failures = 0
        if still_in_waf is None:  # first of all: a slow SIEM does not keep an expired rule in place
            still_in_waf = self.enforce_terms(t)
        touches = []
        for s in self.cfg.services.values():
            if s.name in exclude:
                continue
            if time.monotonic() < self._wait.get(s.name, (0, 0.0))[1]:  # still counts as down
                failures += 1
                continue
            touches.append(s)
        if self.workers > 1 and len(touches) > 1:
            failures += self._in_parallel(touches, t, heartbeat)
        else:
            for s in touches:
                heartbeat()
                try:
                    self._watch(s, t)
                    self._succeeded(s.name)
                except Exception as e:  # a failure with one tenant cannot leave the others unwatched
                    failures += 1
                    self._failed(s.name, e)
        heartbeat()
        failures += self._isolated("purge old data", lambda: self.db.purge_old(t - self.cfg.retention_days * DAY, t))
        failures += self._isolated("expire the rules", lambda: self.db.expire_approved(t))
        failures += self._isolated("remind of rules to remove", lambda: len(self.db.remind_withdrawals(t)) * 0)
        failures += self._isolated("expire old alerts", lambda: len(self.db.expire_pending(t - PENDING_TTL)) * 0)
        failures += self._isolated("withdraw the expired rules", partial(self.withdraw_expired, still_in_waf))
        heartbeat()
        failures += self._isolated("check the WAF rules", self.reconcile)
        if notify:
            failures += self._isolated("notify", lambda: int(bool(self.notify_pending())))
            failures += self._isolated("forward the audit log", self.forward_audit)
        for s in self.cfg.services.values():
            before = t - (s.baseline_days + 1) * DAY
            failures += self._isolated("purge the history", partial(self.db.purge_service, s.name, before))
        # what belongs to a service that is not in the configuration today is kept as long as retention lasts
        failures += self._isolated("purge the history", lambda: self.db.purge(t - self.cfg.retention_days * DAY))
        return failures
