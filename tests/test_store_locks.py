"""A second Store on the same file must not drop the locks the first one holds (POSIX drops them on any close)."""

import os
import sys
from pathlib import Path

import pytest

from oaw.store import Store


def _locks_on(path: Path) -> int:
    inode = str(os.stat(path).st_ino)
    mine = str(os.getpid())
    rows = (line.split() for line in Path("/proc/locks").read_text().splitlines())
    return sum(r[4] == mine and r[5].rsplit(":", 1)[-1] == inode for r in rows if len(r) > 5)


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc/locks")
def test_a_second_store_keeps_the_locks_of_the_first(tmp_path):
    path = tmp_path / "oaw.db"
    first = Store(path)
    assert _locks_on(path), "the open connection should hold a lock on the database"
    Store(path).db.close()
    assert _locks_on(path), "opening the file again dropped the locks of the running connection"
    first.db.close()
