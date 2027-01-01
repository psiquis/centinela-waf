"""The HTTP server shared by the panel and SOC mode: what is required before looking at what is asked.

Time limit for a request to arrive, cap on body and connections, Host header check and
the security headers. What each request does is decided by whoever inherits from ``Handler``.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import ssl
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from oaw.errors import log_detail
from oaw.i18n import LANGUAGES
from oaw.messages import error_body, msg

log = logging.getLogger("oaw")

MAX_BODY = 200_000
MAX_DISCARD = 2_000_000
MAX_CONNECTIONS = 128  # each one takes a thread
MAX_PER_ADDRESS = 32  # so that one address cannot take them all
REQUEST_DEADLINE = 20  # seconds for a whole request to arrive, counting the wait between two


def _not_json(value: str) -> Any:
    raise ValueError(value)


def _is_the_client(e: BaseException) -> bool:
    """A connection that the other end cut, let time out or never finished negotiating: nothing to fix here."""
    return isinstance(e, ConnectionError | TimeoutError | ssl.SSLError)


def read_json(body: bytes) -> dict[str, Any] | None:
    """The JSON object in the body, or None if it is not exactly that."""
    try:
        data = json.loads(body, parse_constant=_not_json)
        if not isinstance(data, dict):
            return None
        json.dumps(data, ensure_ascii=False).encode()  # rejects lone surrogates
    except (ValueError, RecursionError):
        return None
    return data


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version, sys_version = "OAW", ""
    protocol_version = "HTTP/1.1"  # the page reuses the connection
    timeout = 20
    _answered = False  # whether this request already has its status line on the way

    def handle_one_request(self) -> None:
        # "timeout" is per read: a dripping request also needs a total deadline
        self.server.deadline(self.connection.fileno(), REQUEST_DEADLINE)
        try:
            super().handle_one_request()
        finally:
            self.server.without_deadline()

    def _send(
        self, status_code: int, body: str, kind: str = "application/json", hdr: dict[str, str] | None = None
    ) -> None:
        data = body.encode("utf-8", "replace")
        self._answered = True
        self.send_response(status_code)
        for k, v in {
            "Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(data)), "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            **({"Connection": "close"} if self.close_connection or self.server.stopping else {}),
            **(hdr or {}),
        }.items():  # fmt: skip
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Malformed requests do not get the library's error page either."""
        self.close_connection = True
        self._send(int(code), json.dumps(error_body(msg("invalid_request"))))

    def _error(self, status_code: int, message: str) -> None:
        self._send(status_code, json.dumps(error_body(message), ensure_ascii=False))

    def _send_page(self, page: str) -> None:
        """The page with its content policy: only what carries the nonce of this response runs."""
        nonce = secrets.token_urlsafe(16)
        csp = (
            f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; connect-src 'self'; "
            "img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        self._send(
            200, page.replace('nonce="NONCE"', f'nonce="{nonce}"'), "text/html", {"Content-Security-Policy": csp}
        )

    def _cookie(self, name: str) -> str:
        for piece in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = piece.strip().partition("=")
            if k == name:
                return v[:200]
        return ""

    def _language(self) -> str:
        """The language the page says it is in, or "": what a browser sends by itself is a list."""
        given = self.headers.get("Accept-Language") or ""
        return given if given in LANGUAGES else ""

    def _allowed_host(self) -> bool:
        """Stops another site from getting here by making its domain point to this address."""
        hdr = self.headers.get_all("Host") or []
        return len(hdr) == 1 and hdr[0].strip().lower() in self.server.allowed

    def _reject_host(self) -> None:
        self._error(403, msg("host_not_allowed"))

    def _read_body(self) -> bytes | None:
        """The body, or None if it cannot be accepted. It is always consumed: otherwise the response may be lost."""
        length = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or not (length.isascii() and length.isdigit()):
            self.close_connection = True  # we do not know where it ends: what follows is not another request
            self._error(400, msg("unreadable_request"))
            return None
        n = int(length)
        if n <= MAX_BODY:
            body = self.rfile.read(n)
            self.close_connection |= len(body) < n
            return body
        self.close_connection = True
        remaining = min(n, MAX_DISCARD)
        while remaining > 0 and (piece := self.rfile.read(min(remaining, 65_536))):
            remaining -= len(piece)
        self._error(413, msg("request_too_large"))
        return None

    def _serve(self) -> None:
        body = self._read_body()
        self.server.without_deadline()  # it has already arrived in full
        if body is None:
            return
        if not self._allowed_host():
            return self._reject_host()
        url_path, _, query = self.path.partition("?")
        self._answered = False
        try:
            self.dispatch("GET" if self.command == "HEAD" else self.command, url_path, query, body)
        except Exception as e:
            if _is_the_client(e):
                raise
            # whatever fails before or after the API's own handling (a database that cannot be opened or is
            # locked, a full disk, an answer that cannot be written) used to end as a cut connection and a line
            # at DEBUG. It is the operator who has to know. The path goes without its query, which may carry data
            where = "".join(traceback.format_tb(e.__traceback__))
            log.error("request %s %s failed (%s)\n%s", self.command, url_path[:200], log_detail(e), where)
            self.close_connection = True
            if not self._answered:
                self._error(500, msg("internal_error"))

    def dispatch(self, method: str, url_path: str, query: str, body: bytes) -> None:
        raise NotImplementedError

    def do_GET(self) -> None:
        self._serve()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = do_GET

    def log_message(self, *a: Any) -> None: ...


class Server(ThreadingHTTPServer):
    # a client dripping its request cannot stop the shutdown
    daemon_threads = True
    request_queue_size = 128  # the queue of connections waiting to be accepted: the default is 5
    stopping = False
    allowed: frozenset[str] = frozenset()  # accepted values of the Host header
    per_address = MAX_PER_ADDRESS  # 0 behind a proxy: there they all come from the same one

    def __init__(self, address: tuple[str, int], handler: type[Handler]):
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self._gaps = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._deadlines: dict[int, tuple[int, float]] = {}  # thread -> (descriptor, until when)
        self._save_deadlines = threading.Lock()
        self._open: dict[str, int] = {}  # address -> connections
        super().__init__(address, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        address = str(client_address[0])
        with self._save_deadlines:
            full = bool(self.per_address) and self._open.get(address, 0) >= self.per_address
            if not full:
                self._open[address] = self._open.get(address, 0) + 1
        if full or not self._gaps.acquire(blocking=False):  # better to cut than to create endless threads
            log.warning("too many connections at once: rejecting one from %s", address)
            if not full:
                self._leave(address)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._leave(address)
            self._gaps.release()
            raise

    def _leave(self, address: str) -> None:
        with self._save_deadlines:
            self._open[address] -= 1
            if not self._open[address]:
                del self._open[address]

    def shutdown_request(self, request: Any) -> None:
        # before the descriptor is closed: its number can be reused at once by another connection
        self.without_deadline()
        super().shutdown_request(request)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._leave(str(client_address[0]))
            self._gaps.release()

    def deadline(self, descriptor: int, seconds: float) -> None:
        with self._save_deadlines:
            self._deadlines[threading.get_ident()] = descriptor, time.monotonic() + seconds

    def without_deadline(self) -> None:
        with self._save_deadlines:
            self._deadlines.pop(threading.get_ident(), None)

    def service_actions(self) -> None:
        """``serve_forever`` calls it every half second: it cuts the requests that are past their deadline."""
        now = time.monotonic()
        with self._save_deadlines:  # while it is held, the owner thread cannot close the descriptor
            for thread, (descriptor, limit) in list(self._deadlines.items()):
                if now < limit:
                    continue
                del self._deadlines[thread]
                try:
                    with socket.socket(fileno=os.dup(descriptor)) as s:
                        s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def handle_error(self, request: Any, client_address: Any) -> None:
        e = sys.exc_info()[1]
        if e is None or _is_the_client(e):
            log.debug("connection cut: %s", type(e).__name__)
        else:  # not the client hanging up: a failure of ours that nothing else has reported
            where = "".join(traceback.format_tb(e.__traceback__))
            log.error("connection ended by a failure (%s)\n%s", log_detail(e), where)
