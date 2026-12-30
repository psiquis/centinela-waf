from __future__ import annotations

import json
import sqlite3
import sys
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from centinela import service, store
from centinela.evaluation import table
from centinela.model import Traffic
from centinela.simulator import week

END = 1_800_000_000 // 86_400 * 86_400 + 12 * 3_600


@pytest.fixture(autouse=True)
def _close_what_the_test_opens(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Connections opened by the test itself are closed when it ends. Those the program opens and does not
    close still show up as ResourceWarning, which is an error here."""
    open_ones: list[store.Store] = []
    original = store.Store.__init__
    own_fields = {str(Path(m.__file__)) for m in (store, service) if m.__file__}

    def note_down(self: store.Store, *a: Any, **k: Any) -> None:
        original(self, *a, **k)
        frame = sys._getframe(1)
        while frame.f_back and frame.f_code.co_filename in own_fields:  # Centinela(...) opens its own
            frame = frame.f_back
        if Path(frame.f_code.co_filename).parent == Path(__file__).parent:
            open_ones.append(self)

    monkeypatch.setattr(store.Store, "__init__", note_down)
    yield
    for db in open_ones:
        try:
            db.close()
        except sqlite3.ProgrammingError:  # another thread opened it
            pass


@pytest.fixture(scope="session")
def history_data() -> list[tuple[int, dict[str, Any]]]:
    return week(11, END, by_window=60)


@pytest.fixture(scope="session")
def base(history_data: Any) -> Traffic:
    return table([e for _, e in history_data]).aggregate()


class Server:
    """A real HTTP server: the connectors are tested with sockets, not with fake functions."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.responds: Callable[[dict[str, Any]], tuple[int, Any]] = lambda _: (200, {})
        server = self

        class H(BaseHTTPRequestHandler):
            def _all(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                p = {"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body}
                if "json" in (self.headers.get("Content-Type") or ""):
                    p["json"] = json.loads(body)
                server.requests.append(p)
                status_code, r = server.responds(p)
                data = r if isinstance(r, bytes) else json.dumps(r).encode()
                self.send_response(status_code)
                if status_code == 302:
                    self.send_header("Location", "/other")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = _all

            def log_message(self, *a: Any) -> None: ...

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def server() -> Iterator[Server]:
    s = Server()
    yield s
    s.http.shutdown()
    s.http.server_close()
