"""A second connection in the same process must not drop the locks that keep the WAL alive."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from oaw.store import Store

_OTHER = "import sqlite3, sys; d = sqlite3.connect(sys.argv[1]); d.execute('SELECT count(*) FROM windows'); d.close()"


def test_another_process_does_not_delete_the_wal_of_a_running_one(tmp_path: Path) -> None:
    path = tmp_path / "oaw.db"
    first = Store(path, shareable=True)
    second = Store(path, shareable=True)  # as each request of the server does
    first.audit_admin("ana", "add", "user:ana", "written before the other process")
    wal = path.with_name(path.name + "-wal")
    assert wal.exists()

    subprocess.run([sys.executable, "-c", _OTHER, str(path)], check=True)  # for example ``oaw health``

    assert wal.exists(), "the other process took this one for gone and deleted its WAL"
    second.audit_admin("ana", "add", "user:luis", "written after the other process")
    seen = subprocess.run(
        [sys.executable, "-c", "import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute("
         "'SELECT count(*) FROM admin_audit').fetchone()[0])", str(path)],
        check=True, capture_output=True, text=True,
    )  # fmt: skip
    assert int(seen.stdout) == 2
    first.close()
    second.close()
