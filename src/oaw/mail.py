"""The email channel: the same message the other channels carry, through an SMTP server.

Standard library only. The connection goes through the same destination rules as every other one this program opens
(``http.addresses``), is encrypted unless the configuration says in so many words that it need not be, and nothing
that a person or a model typed is ever read as a header or as HTML.
"""

from __future__ import annotations

import contextlib
import email.policy
import html
import re
import smtplib
import socket
import ssl
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime
from typing import Any

from oaw.errors import ConfigError, ExternalServiceError
from oaw.http import Network, _connect, addresses
from oaw.messages import msg

TLS_MODES = ("starttls", "implicit", "none")
DEFAULT_PORTS = {"starttls": 587, "implicit": 465, "none": 25}
MAX_RECIPIENTS = 20
MAX_SUBJECT = 200
MAX_TEXT = 64_000  # characters of the body: an alert is a few dozen lines, and a mail server refuses what is huge
WAIT = 15  # seconds for each step of the conversation
DEADLINE = 60  # and for the whole of it
NAME = "the email channel"
# An address and nothing else: no display name, no comment, no quoted part, nothing a header could be built from.
_ADDRESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def _address(value: object) -> bool:
    return isinstance(value, str) and bool(_ADDRESS.fullmatch(value)) and ".." not in value


def check_email(cfg: Mapping[str, Any], where: str = "notifications") -> dict[str, Any]:
    """The shape of an email channel, with its defaults filled in. Opens nothing."""
    a = dict(cfg)

    def bad(key: str, text: str) -> ConfigError:
        return ConfigError(f"{where}.{key}: {text}", public=msg("email_field_not_valid", field=key))

    host = a.get("host")
    if not (isinstance(host, str) and _HOST.fullmatch(host)):
        raise bad("host", "the name or address of the SMTP server")
    tls = a.setdefault("tls", "starttls")
    if tls not in TLS_MODES:
        raise bad("tls", f"options: {', '.join(TLS_MODES)}")
    if tls == "none" and a.get("allow_plain") is not True:
        # never by omission: without TLS the alert, and the password if there is one, cross the network in the clear
        raise ConfigError(
            f'{where}: tls = "none" sends the mail, and the password, unencrypted: it needs allow_plain = true',
            public=msg("email_plain_refused"),
        )
    if tls != "none":
        a.pop("allow_plain", None)
    port = a.setdefault("port", DEFAULT_PORTS[tls])
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        raise bad("port", "a number between 1 and 65535")
    if not _address(a.get("from")):
        raise bad("from", "one address, such as oaw@example.com")
    to = a.get("to")
    if not isinstance(to, list) or not 1 <= len(to) <= MAX_RECIPIENTS or not all(map(_address, to)):
        raise bad("to", f"a list of 1 to {MAX_RECIPIENTS} addresses")
    if len(set(x.lower() for x in to)) != len(to):
        raise bad("to", "an address is repeated")
    user = a.get("user")
    if user is not None and not (isinstance(user, str) and user and user.isprintable() and len(user) <= 200):
        raise bad("user", "the name the SMTP server knows this program by")
    if bool(user) != bool(a.get("password_env")):
        raise bad("user", "user and password_env go together")
    return a


def one_line(text: str, limit: int) -> str:
    """What goes into a header: a line break in a client name or in what a model wrote must not start another one."""
    return _CONTROL.sub(" ", text).strip()[:limit]


def _cut(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n[...]"


def build(
    sender: str, to: list[str], event: str, title: str, lines: list[str], rule_text: str, delivery: str
) -> EmailMessage:
    """The message: plain text for whoever reads it as text, and the same thing as HTML with every value escaped."""
    from oaw.notifications import PRODUCT

    m = EmailMessage()
    m["From"], m["To"] = sender, ", ".join(to)
    m["Subject"] = one_line(f"OAW {event}: {title}", MAX_SUBJECT)
    m["Date"] = format_datetime(datetime.now(UTC))
    m["Message-ID"] = f"<{delivery}@{sender.rpartition('@')[2]}>"  # the same on a retry: a mail system can drop it
    m["Auto-Submitted"] = "auto-generated"  # RFC 3834: no out-of-office answers to a machine
    m["X-Auto-Response-Suppress"] = "All"
    m["X-OAW-Event"], m["X-OAW-Delivery"] = one_line(event, 40), delivery
    clean = [_CONTROL.sub(" ", x) for x in lines]
    text = _cut(
        "\n".join([one_line(title, 500), "", *clean, *(["", rule_text] if rule_text else []), "", "-- ", PRODUCT])
    )
    m.set_content(text, cte="quoted-printable")
    esc = html.escape
    parts = [f"<h3>{esc(one_line(title, 500))}</h3>", *(f"<p>{esc(x)}</p>" for x in clean)]
    if rule_text:
        parts.append(f"<pre>{esc(rule_text[:MAX_TEXT])}</pre>")
    page = f"<!doctype html><html><body>{''.join(parts)}<p><small>{esc(PRODUCT)}</small></p></body></html>"
    if len(page) > 2 * MAX_TEXT:  # never cut in the middle of a tag: the text, which is already cut, as it is
        page = f"<!doctype html><html><body><pre>{esc(text)}</pre></body></html>"
    m.add_alternative(page, subtype="html", cte="quoted-printable")
    return m


class _Smtp(smtplib.SMTP):
    """Connects only to an address the network policy accepts, and to the one that was checked."""

    def __init__(self, network: Network | None, context: ssl.SSLContext | None, local_hostname: str):
        self._network, self._wrap = network, context
        super().__init__(timeout=WAIT, local_hostname=local_hostname)
        self.raw: socket.socket | None = None

    def hang_up(self) -> None:
        """Ends the conversation from another thread. The duplicate stays valid through STARTTLS."""
        if self.raw is not None:
            with contextlib.suppress(OSError):
                self.raw.shutdown(socket.SHUT_RDWR)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        s = _connect(host, port, timeout, self._network)
        self.raw = s.dup()
        if self._wrap is None:
            return s
        try:
            return self._wrap.wrap_socket(s, server_hostname=host)
        except BaseException:
            s.close()
            raise


class EmailChannel:
    kind = "email"

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        c = check_email(cfg)
        self.host, self.port, self.tls = str(c["host"]), int(c["port"]), str(c["tls"])
        self.sender, self.to, self.user = str(c["from"]), [str(x) for x in c["to"]], str(c.get("user") or "")
        self.network, self.password, self.last_status = network, "", 0
        if self.user:
            self.password = env.get(str(c["password_env"]), "")
            if not self.password:
                public = msg("email_password_missing")
                raise ConfigError(f"missing environment variable {c['password_env']}", public=public)
            if not self.password.isascii():  # smtplib cannot send it, and every pass would fail the same way
                public = msg("email_password_not_ascii")
                raise ConfigError(f"{c['password_env']}: the password has to be ASCII", public=public)
        self.context = ssl.create_default_context(cafile=c.get("ca")) if self.tls != "none" else None
        try:  # to warn when saving; what counts is the check on connecting
            addresses(self.host, self.port, network)
        except OSError:
            pass

    def send(self, p: Mapping[str, Any], rule: Any) -> None:
        from oaw.notifications import _deploy_text, compose, delivery_id, event_of

        title, lines, rule_text = compose(p, rule)
        deploy = _deploy_text(p)
        delivery = str(p.get("delivery") or delivery_id(p["id"], event_of(p), p.get("reminders", 0), self.sender))
        self.deliver(build(self.sender, self.to, event_of(p), title, [*lines, *(["", *deploy] if deploy else [])],
                           rule_text, delivery))  # fmt: skip

    def notice(self, title: str, lines: list[str], delivery: str = "") -> None:
        import secrets

        self.deliver(build(self.sender, self.to, "notice", title, lines, "", delivery or secrets.token_hex(16)))

    def deliver(self, message: EmailMessage) -> None:
        """One conversation, one attempt: retries belong to the next pass. Every failure says what went wrong
        without repeating what the server answered, which may quote an address or a credential."""
        smtp = _Smtp(self.network, self.context if self.tls == "implicit" else None, self.sender.rpartition("@")[2])
        smtp._host = self.host  # what STARTTLS checks the certificate against  # type: ignore[attr-defined]
        # the socket timeout is for each read: a server that answers a byte at a time would never reach it
        deadline = threading.Timer(DEADLINE, smtp.hang_up)
        deadline.daemon = True
        deadline.start()
        try:
            smtp.connect(self.host, self.port)
            if self.tls == "starttls":
                assert self.context is not None  # noqa: S101 - built in the constructor for every mode but "none"
                smtp.starttls(context=self.context)  # raises if the server does not offer it: never a fallback
                smtp.ehlo()
            if self.user:
                smtp.login(self.user, self.password)
            # step by step, and not ``send_message``: that one delivers to whoever accepts and only then says who
            # did not, and the retry of the next pass would write again to those who already have it
            code = smtp.mail(self.sender)[0]
            for to in self.to:
                if code in (250, 251):
                    code = smtp.rcpt(to)[0]
            if code not in (250, 251):
                raise smtplib.SMTPResponseException(code, "")
            code = smtp.data(message.as_bytes(policy=email.policy.SMTP))[0]
            if code != 250:
                raise smtplib.SMTPResponseException(code, "")
            self.last_status = code
        except ExternalServiceError:
            raise  # the destination is not allowed: it already says so
        except ssl.SSLError as e:
            raise self._failure(f"TLS failed ({type(e).__name__})", "email_tls_failed") from None
        except smtplib.SMTPNotSupportedError:
            raise self._failure("the server does not offer STARTTLS or authentication", "email_not_supported") from None
        except smtplib.SMTPAuthenticationError as e:
            raise self._failure(f"login refused ({e.smtp_code})", "email_login_refused", e.smtp_code) from None
        except smtplib.SMTPResponseException as e:
            raise self._failure(f"refused ({e.smtp_code})", "email_refused", e.smtp_code) from None
        except (OSError, smtplib.SMTPException) as e:
            text = f"cannot connect to {self.host}: {type(e).__name__}"
            raise ExternalServiceError(text, public=msg("remote_unreachable", name=NAME)) from None
        finally:
            try:
                smtp.quit()
            except (OSError, smtplib.SMTPException):
                smtp.close()
            deadline.cancel()
            if smtp.raw is not None:
                smtp.raw.close()

    def _failure(self, what: str, code: str, status: int = 0) -> ExternalServiceError:
        public = msg(code, status=status) if status else msg(code)
        return ExternalServiceError(f"{self.host}: {what}", status, public=public)
