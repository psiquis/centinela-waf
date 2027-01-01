"""A small SMTP server for the tests: real sockets, real TLS, and it keeps what it was sent.

The certificate is ``tests/data/smtp_test_cert.pem`` with its key next to it: a self-signed pair made once with the
``openssl`` command for these tests alone (localhost and 127.0.0.1, a hundred years). The standard library cannot
generate one, and the project takes no dependency for it. It protects nothing.
"""

from __future__ import annotations

import base64
import socketserver
import ssl
import threading
from email import message_from_bytes, policy
from email.message import EmailMessage
from pathlib import Path
from typing import Any

DATA = Path(__file__).parent / "data"
CERT, KEY = DATA / "smtp_test_cert.pem", DATA / "smtp_test_key.pem"


def server_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT, KEY)
    return context


class Sink:
    """``mode``: "starttls", "implicit" or "none" (a server that offers no TLS at all). ``users``: who may log in;
    empty means the server offers no AUTH. ``refuse``: recipients it answers 550 to."""

    def __init__(self, mode: str = "starttls", users: dict[str, str] | None = None, refuse: tuple[str, ...] = ()):
        self.mode, self.users, self.refuse = mode, users or {}, refuse
        self.messages: list[dict[str, Any]] = []
        self.commands: list[str] = []
        sink = self

        class Handler(socketserver.StreamRequestHandler):
            def say(self, text: str) -> None:
                self.wfile.write(text.encode() + b"\r\n")
                self.wfile.flush()

            def handle(self) -> None:
                try:
                    self._talk()
                finally:  # the TLS socket is ours: the server only closes the one it accepted
                    if isinstance(self.request, ssl.SSLSocket):
                        self.rfile.close()
                        self.wfile.close()
                        self.request.close()

            def _talk(self) -> None:
                secure = sink.mode == "implicit"
                if secure:
                    self.request = server_context().wrap_socket(self.request, server_side=True)
                    self.setup()
                self.say("220 sink ESMTP")
                sender, to, user, greeted = "", [], "", False
                while line := self.rfile.readline():
                    text = line.decode("utf-8", "replace").rstrip("\r\n")
                    verb = text.split(" ")[0].upper()
                    sink.commands.append(f"{'tls' if secure else 'plain'}:{verb}")
                    if verb == "MAIL" and not greeted:  # as Postfix with smtpd_helo_required
                        self.say("503 5.5.1 send HELO/EHLO first")
                    elif verb in ("EHLO", "HELO"):
                        greeted = True
                        offers = ["sink", "8BITMIME", "SMTPUTF8"]
                        if sink.mode == "starttls" and not secure:
                            offers.append("STARTTLS")
                        if sink.users:
                            offers.append("AUTH PLAIN")
                        self.say("\r\n".join(f"250-{x}" for x in offers[:-1]) + f"\r\n250 {offers[-1]}")
                    elif verb == "STARTTLS" and sink.mode == "starttls" and not secure:
                        self.say("220 go ahead")
                        self.request = server_context().wrap_socket(self.request, server_side=True)
                        self.setup()
                        secure, greeted = True, False  # the client has to greet again
                    elif verb == "AUTH" and sink.users:
                        _, name, password = base64.b64decode(text.split(" ")[2]).decode().split("\0")
                        if sink.users.get(name) == password:
                            user = name
                            self.say("235 ok")
                        else:
                            self.say("535 5.7.8 bad credentials for " + name)
                    elif verb == "MAIL":
                        sender = text.partition(":")[2].split(" ")[0].strip("<>")
                        self.say("250 ok")
                    elif verb == "RCPT":
                        address = text.partition(":")[2].strip().strip("<>")
                        if address in sink.refuse:
                            self.say("550 5.1.1 no such user")
                        else:
                            to.append(address)
                            self.say("250 ok")
                    elif verb == "DATA":
                        self.say("354 end with .")
                        raw = b""
                        while (piece := self.rfile.readline()) not in (b".\r\n", b""):
                            raw += piece[1:] if piece.startswith(b"..") else piece
                        parsed = message_from_bytes(raw, policy=policy.default)
                        assert isinstance(parsed, EmailMessage)
                        sink.messages.append(
                            {"from": sender, "to": list(to), "user": user, "secure": secure, "raw": raw, "mail": parsed}
                        )
                        sender, to = "", []
                        self.say("250 queued")
                    elif verb == "QUIT":
                        self.say("221 bye")
                        return
                    elif verb in ("RSET", "NOOP"):
                        self.say("250 ok")
                    else:
                        self.say("502 not here")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None: ...  # a client that hangs up

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
