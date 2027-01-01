"""The cores of the parallel watcher are lent to a thread and given back. None may stay open after closing."""

from __future__ import annotations

import queue
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from oaw import service
from oaw.config import load


def _core(tmp_path: Path) -> service.Core:
    path = tmp_path / "oaw.toml"
    path.write_text(f'mode = "soc"\ndatabase = "{(tmp_path / "oaw.db").as_posix()}"\n', encoding="utf-8")
    return service.Core(load(path, {}), {})


def _is_closed(db: sqlite3.Connection) -> bool:
    try:
        db.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_a_core_given_back_while_the_workers_close_is_not_left_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The closing arrives between the check of the worker and its return of the core."""
    core = _core(tmp_path)
    lent: list[service.Core] = []
    monkeypatch.setattr(service.Core, "_watch", lambda self, s, t: lent.append(self))
    closer = threading.Thread(target=core.shutdown_workers)

    class CloseFirst(queue.SimpleQueue):  # type: ignore[type-arg]
        def put(self, item: Any, block: bool = True, timeout: float | None = None) -> None:
            closer.start()
            closer.join(0.5)  # with the guard it waits for the core to be back; without it, it has finished
            super().put(item)

    core._idle = CloseFirst()
    core._turn(type("S", (), {"name": "shop"})(), 0, {})  # type: ignore[arg-type]
    closer.join(5)
    assert lent and _is_closed(lent[0].db.db)
    core.db.close()


def test_a_core_that_cannot_be_built_does_not_leave_its_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = _core(tmp_path)
    opened: list[service.Store] = []
    original = service.Store

    def noted(*a: Any, **k: Any) -> service.Store:
        opened.append(original(*a, **k))
        return opened[-1]

    def refuse(*a: Any, **k: Any) -> None:
        raise RuntimeError("no core")

    monkeypatch.setattr(service, "Store", noted)
    monkeypatch.setattr(service, "Core", refuse)
    with pytest.raises(RuntimeError):
        core._borrow()
    assert opened and _is_closed(opened[0].db)
    core.db.close()
