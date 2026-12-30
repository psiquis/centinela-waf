"""Locks per key: a decision on one proposal, or a write to one zone, does not wait for the others."""

from __future__ import annotations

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
