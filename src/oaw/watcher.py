"""What the server shares between requests: the up-to-date configuration and the background threads."""

from __future__ import annotations

import logging
import threading
import time
import traceback
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from oaw import feeds
from oaw.config import Config, Service, read_secrets
from oaw.errors import OAWError, log_detail, public_message
from oaw.inventory import soc_config
from oaw.messages import msg
from oaw.service import Core
from oaw.store import Store

log = logging.getLogger("oaw")
PAUSE = 60
NOTIFY_PAUSE = 10
MAX_LOAD_FAILURES = 3  # afterwards it watches with what there is, without giving up retrying
MAX_IDLE = 16  # open connections kept for the next request
NO_PASS = 900  # seconds without advancing after which the watcher is considered stopped
BEAT_EVERY = 30  # seconds between two writes of the heartbeat that another process can read


class LiveConfig:
    """The SOC configuration, rebuilt only when the inventory or the secrets change."""

    def __init__(self, path: Path, base: Config):
        self.path, self.base = path, base
        self.secrets_file = path.with_name("secrets.env")
        self.ca_dir = path.resolve().with_name("ca")
        # whoever writes a secret and its connection takes it: nobody sees one half without the other
        self.lock = threading.RLock()
        self._signature: Any = None
        self._current: tuple[Config, dict[str, str]] | None = None
        self._idle_connections: list[Store] = []
        self._save = threading.Lock()

    def secret_names(self) -> set[str]:
        """The variables the server file says hold a secret, whatever they are called."""
        cfg = self.base
        sections: list[Mapping[str, Any]] = [cfg.cloudflare, *cfg.models.values()]
        sections += [*cfg.notifications, cfg.audit, cfg.mail_server]
        return {str(x[k]) for x in sections for k in x if str(k).endswith("_env") and x[k]}

    def loaded_secrets(self) -> dict[str, str]:
        return self._current[1] if self._current else {}

    def open_one(self) -> Store:
        return Store(self.base.database)

    @contextmanager
    def borrow(self) -> Iterator[Store]:
        """A connection for one request. Opening them costs: they are reused."""
        with self._save:
            db = self._idle_connections.pop() if self._idle_connections else None
        db = db or Store(self.base.database, shareable=True)
        try:
            yield db
        except BaseException:
            db.close()
            raise
        with self._save:
            if len(self._idle_connections) < MAX_IDLE and not db.db.in_transaction:
                self._idle_connections.append(db)
                return
        db.close()

    def close(self) -> None:
        with self._save:
            idle, self._idle_connections = self._idle_connections, []
        for db in idle:
            db.close()

    def read(self, db: Store) -> tuple[Config, dict[str, str]]:
        with self.lock:
            # the counter is bumped by the database triggers: no need to compare the whole inventory
            s = self.secrets_file.stat() if self.secrets_file.exists() else None
            signature = (db.setting("inventory"), s and (s.st_mtime_ns, s.st_size, s.st_ino, s.st_mode))
            if self._current is None or signature != self._signature:
                self._current = soc_config(self.base, db), read_secrets(self.path)
                self._signature = signature
            return self._current


class Watcher:
    """Loads the history of what is new and runs the cycle, outside the web requests.

    Notifications go out through another thread: a channel that does not answer cannot delay the watch.
    """

    def __init__(self, configuration: LiveConfig, *, until_demo: int | None = None):
        self.configuration, self.until_demo = configuration, until_demo
        self.services: dict[str, Service] = {}
        self.loading: frozenset[str] = frozenset()
        self.errors: dict[str, str] = {}
        self.notes: dict[str, str] = {}  # what is worth knowing about a service without being a failure
        self.wake, self._stop = threading.Event(), threading.Event()
        self._has_notifications = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="watcher", daemon=True)
        self._sender = threading.Thread(target=self._distribute, name="notifications", daemon=True)
        self._c: Core | None = None
        self._ready: set[str] = set()  # complete history
        self._progress: dict[str, tuple[int, int]] = {}  # service -> (up to when, days already loaded)
        self._failures: dict[str, tuple[int, float]] = {}  # history loading: (consecutive failures, not before)
        self._gap_failures: dict[str, int] = {}  # consecutive failures filling the hole of a long stop
        self._reloads: set[str] = set()
        self._heartbeat = time.monotonic()  # last sign of progress: a window read, a service done, a pass over
        self._pass_ended = time.monotonic()  # last complete pass, or start-up
        self._passing = False
        self._failing_since: float | None = None  # first of the passes in a row that ended in a failure
        self._owner: int = 0
        self._owner_db: Store | None = None  # the thread running the pass and its connection
        self._written = 0.0  # when the heartbeat last went to the database

    def start_up(self) -> None:
        self._heartbeat = self._pass_ended = time.monotonic()
        self._thread.start()
        self._sender.start()

    def halt(self, wait: float = 30) -> None:
        self._stop.set()
        self.wake.set()
        self._has_notifications.set()
        limit = time.monotonic() + wait
        for thread in (self._thread, self._sender):
            if thread.is_alive():
                thread.join(max(0.1, limit - time.monotonic()))

    def alive(self) -> bool:
        """Running and advancing: a stuck thread counts as stopped. A pass may take longer than ``NO_PASS`` while
        several services load their history, so what counts is the last sign of progress, not the last full pass."""
        return self._thread.is_alive() and self._sender.is_alive() and self.advancing()

    def advancing(self) -> bool:
        """Progress not long ago, and not one pass after another ending in a failure for all that time."""
        now = time.monotonic()
        failing = self._failing_since is not None and now - self._failing_since >= NO_PASS
        return now - self._heartbeat < NO_PASS and not failing

    def progress(self) -> dict[str, Any]:
        """How the pass is going, for whoever looks at the health with a session."""
        now = time.monotonic()
        return {
            "pass_in_progress": self._passing,
            "last_pass_seconds_ago": int(now - self._pass_ended),
            "last_progress_seconds_ago": int(now - self._heartbeat),
        }

    def _beat(self) -> None:
        """Called from wherever work advances, also from the threads of the services. Only the thread of the
        pass writes it to the database, on its own connection and not more often than ``BEAT_EVERY``."""
        now = self._heartbeat = time.monotonic()
        if self._owner_db is None or threading.get_ident() != self._owner or now - self._written < BEAT_EVERY:
            return
        if not self.advancing():  # every pass fails: starting one more is not progress worth telling
            return
        self._written = now
        try:
            self._owner_db.beat()
        except Exception as e:  # being unable to write it down is not a reason to stop watching
            log.warning("the heartbeat could not be written (%s)", log_detail(e))

    def _stopping(self) -> bool:
        """What the core asks between two windows: asking is itself a sign of progress."""
        self._beat()
        return self._stop.is_set()

    def request_reload(self, name: str) -> None:
        self._reloads.add(name)
        self.wake.set()

    def _loop(self) -> None:
        db = self.configuration.open_one()
        try:
            while not self._stop.is_set():
                pause: float = PAUSE
                try:
                    pause = self.pass_no(db)
                    self._failing_since = None
                except OAWError as e:
                    self._failing_since = self._failing_since or time.monotonic()
                    log.error("failed cycle: %s", e)
                except Exception as e:  # the thread survives, and "health" warns if no pass ends well
                    self._failing_since = self._failing_since or time.monotonic()
                    where = "".join(traceback.format_tb(e.__traceback__))
                    log.error("failed cycle (%s)\n%s", log_detail(e), where)
                self._has_notifications.set()
                if pause:
                    self.wake.wait(pause)
                    self.wake.clear()
        finally:
            if self._c:
                self._c.shutdown_workers()
            db.close()

    def _distribute(self) -> None:
        db = self.configuration.open_one()
        sender: Core | None = None
        try:
            while not self._stop.is_set():
                try:
                    sender = self._up_to_date(sender, db)
                    sender.notify_pending()
                    sender.forward_audit()
                except OAWError as e:
                    log.error("could not send the notifications: %s", e)
                except Exception as e:
                    where = "".join(traceback.format_tb(e.__traceback__))
                    log.error("could not send the notifications (%s)\n%s", log_detail(e), where)
                self._has_notifications.wait(NOTIFY_PAUSE)
                self._has_notifications.clear()
        finally:
            db.close()

    def _up_to_date(self, c: Core | None, db: Store) -> Core:
        cfg, env = self.configuration.read(db)
        if c is None:
            c = Core(cfg, env, store=db, console=False)
            c.fill_gaps = False
        elif cfg is not c.cfg or env is not c.env:
            c.reload(cfg, env)
        c.workers = cfg.workers
        return c

    def pass_no(self, db: Store) -> float:
        """One more day of history for each new service and one cycle for the rest. Returns the pause."""
        self._owner, self._owner_db, self._passing = threading.get_ident(), db, True
        try:
            self._beat()
            pause = self._pass(db)
            self._pass_ended = time.monotonic()
            self._beat()
            return pause
        finally:
            self._passing = False

    def _pass(self, db: Store) -> float:
        c = self._c = self._up_to_date(self._c, db)
        c.should_stop = self._stopping
        # before the history of anybody: a rule past its term does not wait for a slow SIEM
        still_in_waf = c.enforce_terms()
        feeds.refresh_due(c.db, c.cfg.network, heartbeat=self._beat)
        names = set(c.cfg.services)
        self.services = dict(c.cfg.services)
        self._ready &= names
        self._gap_failures = {k: v for k, v in self._gap_failures.items() if k in names}
        self._progress = {k: v for k, v in self._progress.items() if k in names}
        self._failures = {k: v for k, v in self._failures.items() if k in names}
        without_filling = self._fill(c)  # before anything else: loading or analyzing would cover the gap
        pending = [s for s in c.cfg.services.values() if s.name not in self._ready]
        self.loading = self._no_database(pending)
        follow = False
        for s in pending:
            if self._stopping():
                return 0
            follow |= self._load(c, s)
        self.loading = self._no_database([s for s in pending if s.name not in self._ready])
        self._reload_history(c)
        c.should_stop = self._stopping
        c.cycle(
            exclude=self.loading | without_filling, notify=not self._sender.is_alive(), heartbeat=self._beat,
            still_in_waf=still_in_waf,
        )  # fmt: skip
        failed_ones = {k: v for k, v in self.errors.items() if k in self._failures or k in self._gap_failures}
        self.errors = {**c.errors, **failed_ones}
        self._report_health(c)
        return 0 if follow else PAUSE

    def _report_health(self, c: Core) -> None:
        now = int(time.time())
        states = {name: "error" for name in (*c.cfg.errors, *self.errors)}
        for s in c.cfg.services.values():
            last = c.db.last_window(s.name)
            if s.name in states or s.name in self.loading or last is None:
                continue
            if now - last - s.window_minutes * 60 > (3 * s.window_minutes + s.delay_minutes) * 60:
                states[s.name] = "behind"
        c.check_health(now, states)

    def _no_database(self, pending: list[Service]) -> frozenset[str]:
        """Those not yet watched: their history is awaited as long as it is not failing."""
        return frozenset(s.name for s in pending if self._failures.get(s.name, (0, 0))[0] < MAX_LOAD_FAILURES)

    def _fill(self, c: Core) -> frozenset[str]:
        """The gap of a long stop, checked on every pass: a SIEM may be down for days while the process is up.
        Returns those that cannot be analyzed yet."""
        out = set()
        c.should_stop = self._stopping
        for s in c.cfg.services.values():
            self._beat()
            now = int(time.time())
            gap = c.gap(s, now)
            if not gap:
                self._gap_failures.pop(s.name, None)
                continue
            try:
                c.fill_gap(s, now)
            except Exception as e:
                times = self._gap_failures[s.name] = self._gap_failures.get(s.name, 0) + 1
                text = (
                    public_message(e) if isinstance(e, OAWError) else msg("unexpected_failure", kind=type(e).__name__)
                )
                self.errors[s.name] = msg("history_load_failed", why=text)
                log.error("%s: %s%s", s.name, self.errors[s.name], _aside(e))
                if times < MAX_LOAD_FAILURES:
                    out.add(s.name)
            else:
                self._gap_failures.pop(s.name, None)
                hours = len(gap) * s.window_minutes // 60
                self.notes[s.name] = msg("long_stop", hours=hours)
        return frozenset(out)

    def _reload_history(self, c: Core) -> None:
        for name in list(self._reloads):
            self._beat()
            s = c.cfg.services.get(name)
            if s is None:
                self._reloads.discard(name)
                continue
            try:
                done_count, remaining = c.reload_history(s)
            except Exception as e:
                self._reloads.discard(name)
                self._fail(name, e)
                continue
            log.info("%s: %d history windows reloaded, %d remaining", name, done_count, remaining)
            if not remaining or not done_count:
                self._reloads.discard(name)

    def _until(self, c: Core, s: Service) -> int:
        """Only what precedes what is already there is loaded: what comes after has to be analyzed by the cycle."""
        first = c.db.first_window(s.name)
        if first is not None:
            return first + s.delay_minutes * 60
        if self.until_demo is not None:  # in the demo, the attack is left just outside the history
            return self.until_demo + s.delay_minutes * 60
        return int(time.time()) - s.window_minutes * 60

    def _load(self, c: Core, s: Service) -> bool:
        """True if there is history left to load without waiting."""
        if s.name not in self._progress:
            if c.enough_baseline(s, int(time.time())):
                self._ready.add(s.name)
                return False
            self._progress[s.name] = (self._until(c, s), 0)
        if time.monotonic() < self._failures.get(s.name, (0, 0))[1]:
            return False
        until, days = self._progress[s.name]
        limit = time.monotonic() + c.cfg.service_timeout_seconds
        c.should_stop = lambda: self._stopping() or time.monotonic() > limit
        try:
            # one day at a time: a large history does not leave the others unwatched
            c.backfill(s, days + 1, until)
            integer = not c.pending(s, until, days + 1)
        except Exception as e:
            self._fail(s.name, e)
            return False
        self._failures.pop(s.name, None)
        self.errors.pop(s.name, None)
        if not integer:
            return True
        self._progress[s.name] = (until, days + 1)
        if days + 1 >= s.baseline_days:
            self._ready.add(s.name)
            return False
        return True

    def _fail(self, name: str, e: Exception) -> None:
        text = public_message(e) if isinstance(e, OAWError) else msg("unexpected_failure", kind=type(e).__name__)
        self.errors[name] = msg("history_load_failed", why=text)
        times = self._failures.get(name, (0, 0))[0] + 1
        wait = min(3_600, 30 * 2 ** min(10, times - 1))
        self._failures[name] = times, time.monotonic() + wait
        log.error("%s: %s%s (attempt %d, the next one in %d s)", name, self.errors[name], _aside(e), times, wait)


def _aside(e: Exception) -> str:
    """What only the log may add about a failure nobody expected: see ``log_detail``."""
    return "" if isinstance(e, OAWError) or log_detail(e) == type(e).__name__ else f" [{log_detail(e)}]"
