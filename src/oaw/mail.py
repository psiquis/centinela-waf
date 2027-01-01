"""The email channel: the same message the other channels carry, or one written from a template, through an SMTP
server.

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
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime
from typing import Any

from oaw import templates
from oaw.errors import ConfigError, ExternalServiceError
from oaw.http import Network, _connect, addresses
from oaw.messages import msg

TLS_MODES = ("starttls", "implicit", "none")
DEFAULT_PORTS = {"starttls": 587, "implicit": 465, "none": 25}
MAX_RECIPIENTS = 20
MAX_SUBJECT = 200
MAX_BODY = 10_000  # characters of a text template
MAX_HTML = 30_000  # and of an HTML one
MAX_FROM_NAME = 100
# a channel has a name when a client has more than one of them
NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
MAX_TEXT = 64_000  # characters of the body: an alert is a few dozen lines, and a mail server refuses what is huge
WAIT = 15  # seconds for each step of the conversation
DEADLINE = 60  # and for the whole of it
NAME = "the email channel"
# An address and nothing else: no display name, no comment, no quoted part, nothing a header could be built from.
_ADDRESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_BODY_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _address(value: object) -> bool:
    return isinstance(value, str) and bool(_ADDRESS.fullmatch(value)) and ".." not in value


# how the mail server is reached and who logs in: a channel has all of it of its own, or none of it
CONNECTION_KEYS = ("host", "port", "tls", "allow_plain", "user", "password_env", "ca")
# what the server of the platform lends to a channel without one of its own
SERVER_KEYS = (*CONNECTION_KEYS, "from", "from_name", "reply_to")


def with_server(channel: Mapping[str, Any], server: Mapping[str, Any]) -> dict[str, Any]:
    """An email channel that names no ``host`` takes the server of the platform. One that does takes nothing from
    it: the password of the platform only ever goes to the server it was written for."""
    if "host" in channel:
        return dict(channel)
    return {**{k: server[k] for k in SERVER_KEYS if k in server}, **channel}


def check_server(cfg: Any, where: str = "mail_server") -> dict[str, Any]:
    """The mail server of the platform: the connection and the sender."""
    if not isinstance(cfg, Mapping) or (unknown := set(cfg) - set(SERVER_KEYS)) or "host" not in cfg:
        raise ConfigError(
            f"{where}: a table with {', '.join(SERVER_KEYS)}; host and from are required"
            + (f". Unknown: {', '.join(sorted(map(str, unknown)))}" if isinstance(cfg, Mapping) and unknown else ""),
            public=msg("email_field_not_valid", field="host"),
        )
    checked = check_email({**cfg, "to": ["check@example.invalid"]}, where)
    checked.pop("to")
    return checked


def check_email(cfg: Mapping[str, Any], where: str = "notifications") -> dict[str, Any]:
    """The shape of an email channel, with its defaults filled in. Opens nothing."""
    a = dict(cfg)

    def bad(key: str, text: str) -> ConfigError:
        return ConfigError(f"{where}.{key}: {text}", public=msg("email_field_not_valid", field=key))

    if "host" in a:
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
    else:  # the server of the platform: nothing of the connection can be said here
        if extra := [k for k in CONNECTION_KEYS if a.get(k) not in (None, "", False)]:
            raise bad(extra[0], "only with a host of its own")
        for k in (*CONNECTION_KEYS, "from"):
            if a.get(k) in (None, "", False):
                a.pop(k, None)
        if "from" in a and not _address(a["from"]):
            raise bad("from", "one address, such as oaw@example.com")
    seen: set[str] = set()
    for key in ("to", "cc", "bcc"):
        if key != "to" and a.get(key) in (None, []):
            a.pop(key, None)
            continue
        listed = a.get(key)
        if not isinstance(listed, list) or not listed or not all(map(_address, listed)):
            raise bad(key, f"a list of 1 to {MAX_RECIPIENTS} addresses")
        for x in listed:
            if x.lower() in seen:
                raise bad(key, "an address is repeated")
            seen.add(x.lower())
        if len(seen) > MAX_RECIPIENTS:
            raise bad(key, f"to, cc and bcc together take {MAX_RECIPIENTS} addresses at most")
    _check_message(a, bad)
    user = a.get("user")
    if user is not None and not (isinstance(user, str) and user and user.isprintable() and len(user) <= 200):
        raise bad("user", "the name the SMTP server knows this program by")
    if bool(user) != bool(a.get("password_env")):
        raise bad("user", "user and password_env go together")
    return a


def _check_message(a: dict[str, Any], bad: Callable[[str, str], ConfigError]) -> None:
    """The optional keys that say how the message looks. An empty one is the same as an absent one."""
    for key in ("name", "reply_to", "from_name", "subject", "body", "html"):
        if a.get(key) in (None, ""):
            a.pop(key, None)
    if "name" in a and not (isinstance(a["name"], str) and NAME_RE.fullmatch(a["name"])):
        raise bad("name", "lower case letters, digits and hyphens, 32 at most")
    if "reply_to" in a and not _address(a["reply_to"]):
        raise bad("reply_to", "one address")
    for key, limit in (("from_name", MAX_FROM_NAME), ("subject", MAX_SUBJECT)):
        if key in a and not (isinstance(a[key], str) and len(a[key]) <= limit and not _CONTROL.search(a[key])):
            raise bad(key, f"one line of {limit} characters at most")
    for key, limit in (("body", MAX_BODY), ("html", MAX_HTML)):
        if key not in a:
            continue
        if not isinstance(a[key], str) or len(a[key]) > limit:
            raise bad(key, f"{limit} characters at most")
        a[key] = a[key].replace("\r\n", "\n")
        if _BODY_CONTROL.search(a[key]):
            raise bad(key, "no control characters but line breaks and tabs")
    for key in ("subject", "body", "html"):
        if key in a and (wrong := templates.unknown(a[key])):
            raise ConfigError(
                f"notifications.{key}: {wrong} is not a variable. Options: {', '.join(templates.VARIABLES)}",
                public=msg("email_variable_unknown", field=key, variable=wrong),
            )


def one_line(text: str, limit: int) -> str:
    """What goes into a header: a line break in a client name or in what a model wrote must not start another one."""
    return _CONTROL.sub(" ", text).strip()[:limit]


def _cut(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n[...]"


@dataclass(frozen=True)
class Style:
    """How the messages of one channel look and who else gets them."""

    to: tuple[str, ...]
    cc: tuple[str, ...] = ()
    bcc: tuple[str, ...] = ()
    reply_to: str = ""
    from_name: str = ""
    subject: str = ""
    body: str = ""
    html: str = ""

    @classmethod
    def of(cls, c: Mapping[str, Any]) -> Style:
        """From a channel that ``check_email`` has accepted."""
        lists = {k: tuple(str(x) for x in c.get(k, ())) for k in ("to", "cc", "bcc")}
        texts = {k: str(c.get(k) or "") for k in ("reply_to", "from_name", "subject", "body", "html")}
        return cls(**lists, **texts)  # type: ignore[arg-type]

    @property
    def recipients(self) -> tuple[str, ...]:
        return (*self.to, *self.cc, *self.bcc)


def build(
    sender: str, style: Style, event: str, title: str, lines: list[str], rule_text: str, delivery: str,
    values: Mapping[str, str] | None = None,
) -> EmailMessage:  # fmt: skip
    """The message: plain text for whoever reads it as text, and the same thing as HTML with every value escaped.

    With ``values`` the templates of the channel write what they cover; without them, as for a notice about the
    server, the standard message. ``bcc`` never appears in a header."""
    from oaw.notifications import PRODUCT

    m = EmailMessage()
    m["From"] = Address(style.from_name, *sender.rsplit("@", 1)) if style.from_name else sender
    m["To"] = ", ".join(style.to)
    if style.cc:
        m["Cc"] = ", ".join(style.cc)
    if style.reply_to:
        m["Reply-To"] = style.reply_to
    subject = templates.render(style.subject, values) if values is not None and style.subject else ""
    m["Subject"] = one_line(subject, MAX_SUBJECT) or one_line(f"OAW {event}: {title}", MAX_SUBJECT)
    m["Date"] = format_datetime(datetime.now(UTC))
    m["Message-ID"] = f"<{delivery}@{sender.rpartition('@')[2]}>"  # the same on a retry: a mail system can drop it
    m["Auto-Submitted"] = "auto-generated"  # RFC 3834: no out-of-office answers to a machine
    m["X-Auto-Response-Suppress"] = "All"
    m["X-OAW-Event"], m["X-OAW-Delivery"] = one_line(event, 40), delivery
    clean = [_CONTROL.sub(" ", x) for x in lines]
    esc = html.escape
    if values is not None and style.body:
        text = _cut(templates.render(style.body, values))
        page = _page(f'<pre style="white-space:pre-wrap;font-family:inherit">{esc(text)}</pre>')
    else:
        text = _cut(
            "\n".join([one_line(title, 500), "", *clean, *(["", rule_text] if rule_text else []), "", "-- ", PRODUCT])
        )
        parts = [f"<h3>{esc(one_line(title, 500))}</h3>", *(f"<p>{esc(x)}</p>" for x in clean)]
        if rule_text:
            parts.append(f"<pre>{esc(rule_text[:MAX_TEXT])}</pre>")
        page = _page("".join([*parts, f"<p><small>{esc(PRODUCT)}</small></p>"]))
    if values is not None and style.html:
        page = templates.render(style.html, values, escape=True)
    m.set_content(text, cte="quoted-printable")
    if len(page) > 2 * MAX_TEXT:  # never cut in the middle of a tag: the text, which is already cut, as it is
        page = _page(f"<pre>{esc(text)}</pre>")
    m.add_alternative(page, subtype="html", cte="quoted-printable")
    return m


def _page(content: str) -> str:
    return f"<!doctype html><html><body>{content}</body></html>"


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
        if "host" not in c:
            raise ConfigError(
                "no mail server: none of its own and none for the platform", public=msg("email_no_server")
            )
        self.host, self.port, self.tls = str(c["host"]), int(c["port"]), str(c["tls"])
        self.sender, self.style, self.user = str(c["from"]), Style.of(c), str(c.get("user") or "")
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
        event = event_of(p)
        delivery = str(p.get("delivery") or delivery_id(p["id"], event, p.get("reminders", 0), self.sender))
        values = templates.values_of(p, event, title, lines, rule_text, deploy)
        self.deliver(build(self.sender, self.style, event, title, [*lines, *(["", *deploy] if deploy else [])],
                           rule_text, delivery, values))  # fmt: skip

    def notice(self, title: str, lines: list[str], delivery: str = "") -> None:
        import secrets

        delivery = delivery or secrets.token_hex(16)
        self.deliver(build(self.sender, self.style, "notice", title, lines, "", delivery))

    def test(self, client: str, title: str, text: str, delivery: str) -> None:
        """The message of an alert with made-up values, so that the templates can be seen before a real one."""
        values = templates.sample(client, title, text)
        self.deliver(build(self.sender, self.style, "notice", title, [text], "", delivery, values))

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
            smtp.ehlo_or_helo_if_needed()  # nothing above has greeted without TLS upgrade or login
            code = smtp.mail(self.sender)[0]
            for to in self.style.recipients:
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
