"""The server demo reads the database it has just filled, whatever the environment says (the image sets it)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from oaw import server
from oaw.auth import Auth
from oaw.store import Store


class Stop(Exception):
    pass


def test_the_demo_keeps_its_own_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OAW_DATABASE", str(tmp_path / "somewhere-else.db"))
    seen: list[bool] = []

    def look(path: Path, *a: Any, **k: Any) -> None:
        cfg = server.load(path, server.read_secrets(path))  # as the server itself loads it
        db = Store(cfg.database)
        try:
            seen.append(any(u.name == "ana" for u in Auth(db).users()))
        finally:
            db.close()
            k["account"].close()
        raise Stop

    monkeypatch.setattr(server, "Soc", look)
    with pytest.raises(Stop):
        server.serve(tmp_path / "unused.toml", "127.0.0.1:0", demo=True)
    assert seen == [True]
