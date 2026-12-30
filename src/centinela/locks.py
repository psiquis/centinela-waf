"""Locks per key: a decision on one proposal, or a write to one zone, does not wait for the others."""

from __future__ import annotations

import fcntl
import os
import threading
import time
from collections.abc import Hashable, Iterator
from contextlib import contextmanager


class Locks:
    def __init__(self) -> None:
        self._save = threading.Condition()
        self._alive: dict[Hashable, tuple[threading.RLock, int]] = {}  # lock and how many are using or waiting for it

    @contextmanager
    def holding(self, key: Hashable) -> Iterator[None]:
        with self._save:
            lock, uses = self._alive.get(key) or (threading.RLock(), 0)
            self._alive[key] = lock, uses + 1
        try:
            with lock:
                yield
        finally:
            with self._save:
                lock, uses = self._alive[key]
                if uses > 1:
                    self._alive[key] = lock, uses - 1
                else:
                    del self._alive[key]
                    self._save.notify_all()

    def wait(self, seconds: float) -> bool:
        """Waits until none is in use. False if the time runs out."""
        limit = time.monotonic() + seconds
        with self._save:
            while self._alive:
                remains = limit - time.monotonic()
                if remains <= 0:
                    return False
                self._save.wait(remains)
        return True


_FILES: dict[str, int] = {}
_FILES_GUARD = threading.Lock()
_HELD = threading.local()


@contextmanager
def across_processes(path: str, key: int) -> Iterator[None]:
    """One key at a time among all the processes that share ``path``: the server and the command line.

    A record lock belongs to the process, so threads must be kept apart by the caller (``Locks``). The file
    is opened once and never closed: closing any descriptor of it would drop the locks of the process.
    """
    held: set[tuple[str, int]] = getattr(_HELD, "keys", set())
    if (path, key) in held:
        yield
        return
    with _FILES_GUARD:
        if path not in _FILES:
            _FILES[path] = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.lockf(_FILES[path], fcntl.LOCK_EX, 1, key)
    _HELD.keys = held | {(path, key)}
    try:
        yield
    finally:
        _HELD.keys = held
        fcntl.lockf(_FILES[path], fcntl.LOCK_UN, 1, key)
