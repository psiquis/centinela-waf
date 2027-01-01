"""The email channel against a real SMTP conversation: TLS, login, what the message carries and what it never does."""

from __future__ import annotations

import contextlib
import logging
import re
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from oaw import mail
from oaw.cli import _load_at_once
from oaw.config import parse_config
from oaw.errors import ConfigError, ExternalServiceError, OAWError, public_message
from oaw.http import Network
from oaw.mail import MAX_TEXT, EmailChannel, Style, build, check_email
from oaw.notifications import compose, create_channels
from oaw.service import Core
from oaw.simulator import window
from tests.conftest import END
from tests.smtp_sink import CERT, Sink
from tests.test_service import conf, write

PASSWORD = "smtp-pass-only-for-tests"
LOGIN = {"user": "oaw", "password_env": "P"}
BASE = {"type": "email", "host": "127.0.0.1", "from": "oaw@example.com", "to": ["soc@example.com"]}


@pytest.fixture
def sinks() -> Iterator[Any]:
    made: list[Sink] = []

    def make(mode: str = "starttls", **more: Any) -> Sink:
        made.append(Sink(mode, **more))
        return made[-1]

    yield make
    for s in made:
        s.close()


def channel(sink: Sink, network: Network | None = None, **more: Any) -> EmailChannel:
    cfg = {**BASE, "port": sink.port, "tls": sink.mode, "ca": str(CERT), **more}
    if cfg["tls"] == "none":
        cfg.pop("ca")
        cfg.setdefault("allow_plain", True)
    return EmailChannel(cfg, {"P": PASSWORD}, network)


# --- transport ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["starttls", "implicit"])
def test_delivered_over_tls_with_a_login(sinks: Any, mode: str) -> None:
    sink = sinks(mode, users={"oaw": PASSWORD})
    ch = channel(sink, **LOGIN, to=["soc@example.com", "duty@example.com"])
    ch.notice("[Open Autonomous WAF] ACME", ["shop fails"], "a" * 32)
    (got,) = sink.messages
    assert got["secure"] and got["user"] == "oaw" and got["from"] == "oaw@example.com"
    assert got["to"] == ["soc@example.com", "duty@example.com"] and ch.last_status == 250
    # nothing that matters crossed in the clear: with STARTTLS only the greeting and the upgrade did
    plain = [c for c in sink.commands if c.startswith("plain:")]
    assert plain == (["plain:EHLO", "plain:STARTTLS"] if mode == "starttls" else [])
    assert sink.commands[-4:] == ["tls:MAIL", "tls:RCPT", "tls:RCPT", "tls:DATA"] or "tls:QUIT" in sink.commands


def test_plain_smtp_only_when_the_configuration_says_so(sinks: Any) -> None:
    sink = sinks("none")
    with pytest.raises(ConfigError) as e:
        EmailChannel({**BASE, "port": sink.port, "tls": "none"}, {})
    assert "allow_plain" in str(e.value) and public_message(e.value).startswith("Email without TLS")
    for almost in ("true", 1, "yes", None, False):
        with pytest.raises(ConfigError):
            check_email({**BASE, "tls": "none", "allow_plain": almost})
    assert sink.messages == [] and sink.commands == []
    channel(sink).notice("t", ["l"])
    assert len(sink.messages) == 1 and not sink.messages[0]["secure"]
    # the default is STARTTLS on 587, and allow_plain means nothing once there is TLS
    filled = check_email({**BASE, "allow_plain": True})
    assert (filled["tls"], filled["port"]) == ("starttls", 587) and "allow_plain" not in filled
    assert check_email({**BASE, "tls": "implicit"})["port"] == 465


def test_never_falls_back_to_plain_when_tls_is_asked_for(sinks: Any, caplog: Any) -> None:
    """A server, or somebody in the middle, that does not offer STARTTLS gets no mail and no password."""
    sink = sinks("none", users={"oaw": PASSWORD})
    ch = EmailChannel({**BASE, "port": sink.port, "user": "oaw", "password_env": "P", "ca": str(CERT)}, {"P": PASSWORD})
    with caplog.at_level(logging.DEBUG), pytest.raises(OAWError) as e:
        ch.notice("t", ["l"])
    assert public_message(e.value).startswith("The email server does not offer STARTTLS")
    assert sink.messages == [] and not {"plain:AUTH", "plain:MAIL", "plain:DATA"} & set(sink.commands)
    assert PASSWORD not in caplog.text + str(e.value)


def test_a_certificate_that_is_not_trusted_stops_everything(sinks: Any) -> None:
    for mode in ("starttls", "implicit"):
        sink = sinks(mode, users={"oaw": PASSWORD})
        cfg = {**BASE, "port": sink.port, "tls": mode, "user": "oaw", "password_env": "P"}  # no ca: not trusted
        with pytest.raises(OAWError) as e:
            EmailChannel(cfg, {"P": PASSWORD}).notice("t", ["l"])
        assert "TLS" in public_message(e.value) and sink.messages == []
        assert not [c for c in sink.commands if c.endswith((":AUTH", ":MAIL"))]
    # and one for another name is not this server's
    sink = sinks("implicit")
    with pytest.raises(OAWError):
        EmailChannel({**BASE, "host": "127.0.0.2", "port": sink.port, "tls": "implicit", "ca": str(CERT)}, {}).notice(
            "t", ["l"]
        )


def test_refusals_say_what_happened_and_nothing_the_server_said(sinks: Any, caplog: Any) -> None:
    sink = sinks("starttls", users={"oaw": "another"}, refuse=("gone@example.com",))
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(OAWError) as bad_login:
            channel(sink, **LOGIN).notice("t", ["l"])
        with pytest.raises(OAWError) as bad_recipient:
            channel(sink, to=["soc@example.com", "gone@example.com"]).notice("t", ["l"])
        with pytest.raises(OAWError) as no_auth:
            channel(sinks("starttls"), **LOGIN).notice("t", ["l"])
    assert public_message(bad_login.value) == "The email server refuses the user or the password (535)."
    assert public_message(bad_recipient.value) == "The email server refused the message (550)."
    assert "does not offer" in public_message(no_auth.value)
    said = caplog.text + "".join(str(e.value) + public_message(e.value) for e in (bad_login, bad_recipient, no_auth))
    assert PASSWORD not in said and "bad credentials for" not in said and "gone@example.com" not in said
    assert sink.messages == []  # one recipient refused: the message is not half delivered in silence
    with pytest.raises(ConfigError) as missing:
        channel(sink, **{**LOGIN, "password_env": "OTHER"})
    assert public_message(missing.value) == "The password of the email channel is missing."


def test_a_server_that_does_not_answer_is_given_up_on(monkeypatch: Any) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    held: list[socket.socket] = []
    threading.Thread(target=lambda: held.append(listener.accept()[0]), daemon=True).start()
    monkeypatch.setattr(mail, "WAIT", 0.5)
    try:
        cfg = {**BASE, "port": listener.getsockname()[1], "tls": "none", "allow_plain": True}
        start = time.monotonic()
        with pytest.raises(OAWError) as e:
            EmailChannel(cfg, {}).notice("t", ["l"])
        assert time.monotonic() - start < 5 and public_message(e.value).startswith(
            "Cannot connect to the email channel"
        )
        with pytest.raises(OAWError):  # and one where nobody listens
            listener.close()
            EmailChannel(cfg, {}).notice("t", ["l"])
    finally:
        for s in (*held, listener):
            s.close()


def test_smtp_goes_through_the_network_policy(sinks: Any) -> None:
    sink = sinks("none")
    closed, opened = Network(), Network(("127.0.0.1",))
    with pytest.raises(OAWError) as e:  # a console user cannot make the server talk to an internal mail relay
        channel(sink, closed)
    assert "127.0.0.1" in public_message(e.value) and "not allowed" in str(e.value)
    # the check that counts is on connecting: a channel built before the policy changed is still held to it
    built = channel(sink, opened)
    built.network = closed
    with pytest.raises(OAWError):
        built.notice("t", ["l"])
    assert sink.commands == [] and sink.messages == []
    channel(sink, opened).notice("t", ["l"])
    assert len(sink.messages) == 1
    for host in ("169.254.169.254", "metadata.google.internal", "[fe80::1]"[1:-1]):  # never, whatever is allowed
        with pytest.raises(OAWError):
            EmailChannel({**BASE, "host": host, "tls": "none", "allow_plain": True}, {}, None).notice("t", ["l"])
    with pytest.raises(OAWError):
        EmailChannel({**BASE, "host": "10.1.2.3", "port": 25}, {}, Network(("192.168.0.0/16",)))


# --- the message ----------------------------------------------------------------------------------------------------


def test_headers_a_mail_system_expects() -> None:
    m = build("oaw@example.com", Style(to=("a@example.com", "b@example.com")), "alert.created", "[acme/shop] Possible attack (1a2b3c4d)",
              ["one", "two"], "(ip.src.asnum eq 64500)", "f" * 32)  # fmt: skip
    assert m["From"] == "oaw@example.com" and m["To"] == "a@example.com, b@example.com"
    assert m["Subject"] == "OAW alert.created: [acme/shop] Possible attack (1a2b3c4d)"
    assert m["Message-ID"] == f"<{'f' * 32}@example.com>" and m["Auto-Submitted"] == "auto-generated"
    assert m["X-OAW-Event"] == "alert.created" and m["X-OAW-Delivery"] == "f" * 32
    assert re.fullmatch(r"\w{3}, \d{2} \w{3} \d{4} \d{2}:\d{2}:\d{2} \+0000", m["Date"]) and m["MIME-Version"] == "1.0"
    text, page = m.get_body(("plain",)), m.get_body(("html",))
    assert text is not None and page is not None and m.get_content_type() == "multipart/alternative"
    assert text.get_content().splitlines()[:5] == ["[acme/shop] Possible attack (1a2b3c4d)", "", "one", "two", ""]
    assert (
        "(ip.src.asnum eq 64500)" in text.get_content() and "<pre>(ip.src.asnum eq 64500)</pre>" in page.get_content()
    )
    assert "Bcc" not in m and "Cc" not in m and "Reply-To" not in m


HOSTILE = [
    "ACME</p><script>alert(1)</script>", '<img src=x onerror="fetch(1)">', "<a href='https://evil.example'>click</a>",
    "a & b < c > d \" e ' f", "line one\r\nBcc: evil@example.com", "x\nSubject: other\n\n<b>body</b>",
    "tab\tand\x00null\x0b\x0c", "\u2028separator\u2029", "ünïcödé 攻撃 €", "a" * 5_000, "=?utf-8?q?fake?=",
]  # fmt: skip


@pytest.mark.parametrize("value", HOSTILE)
def test_hostile_values_are_neutralised(sinks: Any, value: str) -> None:
    """A client name, a known-actor note or what a model wrote, in the title and in the lines, through a real
    conversation: one subject, no header of theirs, and no markup that is not escaped."""
    sink = sinks("none")
    channel(sink).deliver(build("oaw@example.com", Style(to=("soc@example.com",)), "alert.created", f"[{value}/shop] Possible attack",
                                [f"Known actor present: {value} (9 requests).", value], value, "d" * 32))  # fmt: skip
    (got,) = sink.messages
    m, raw = got["mail"], got["raw"].decode("ascii")  # everything outside ASCII is encoded
    head, _, _ = raw.partition("\r\n\r\n")
    names = [line.split(":")[0] for line in head.split("\r\n") if line and not line.startswith((" ", "\t"))]
    assert names == ["From", "To", "Subject", "Date", "Message-ID", "Auto-Submitted", "X-Auto-Response-Suppress",
                     "X-OAW-Event", "X-OAW-Delivery", "MIME-Version", "Content-Type"]  # fmt: skip
    assert got["to"] == ["soc@example.com"] and m["Bcc"] is None and len(m.get_all("Subject")) == 1
    subject = str(m["Subject"]).lstrip()  # Python 3.11 folds right after the name when the first word is long
    assert (
        "\n" not in subject
        and "\r" not in subject
        and len(subject) <= 200
        and subject.startswith("OAW alert.created: [")
    )
    page = m.get_body(("html",)).get_content()
    # the only tags are the ones this program writes: everything else arrived as text
    tags = set(re.findall(r"<[^>]*>", page))
    assert tags <= {"<!doctype html>", "<html>", "</html>", "<body>", "</body>", "<h3>", "</h3>", "<p>", "</p>",
                    "<pre>", "</pre>", "<small>", "</small>"}, tags  # fmt: skip
    assert "<script" not in page and 'onerror="' not in page and "href='" not in page
    text = m.get_body(("plain",)).get_content()
    if value.isprintable() and len(value) < 400:
        assert value in text  # as text, it is all there


def test_a_long_message_is_cut_not_refused(sinks: Any) -> None:
    sink = sinks("none")
    m = build(
        "oaw@example.com",
        Style(to=("soc@example.com",)),
        "alert.created",
        "t" * 2_000,
        ["<b>" + "x" * 90_000] * 3,
        "r" * 200_000,
        "d" * 32,
    )
    channel(sink).deliver(m)
    (got,) = sink.messages
    text, page = got["mail"].get_body(("plain",)).get_content(), got["mail"].get_body(("html",)).get_content()
    assert len(text) <= MAX_TEXT + 100 and text.rstrip().endswith("[...]") and len(page) <= 2 * MAX_TEXT + 200
    assert "<b>" not in page and len(str(got["mail"]["Subject"])) <= 200 and len(got["raw"]) < 400_000


@pytest.mark.parametrize("bad", [
    {"to": ["a@example.com\r\nBcc: evil@example.com"]}, {"to": ["a@example.com, evil@example.com"]},
    {"to": ["Evil <a@example.com>"]}, {"to": ["a@example.com "]}, {"to": []}, {"to": "a@example.com"},
    {"to": ["a@example.com"] * 2}, {"to": ["A@example.com", "a@example.com"]}, {"to": [f"u{i}@example.com" for i in range(21)]},
    {"to": ["a@b"], "from": "a\n@example.com"}, {"from": "oaw@example.com\r\nX: 1"}, {"from": '"a b"@example.com'},
    {"from": "oaw@exa mple.com"}, {"from": "a..b@example.com"}, {"from": ""}, {"from": None},
    {"host": "smtp.example.com\r\n"}, {"host": "a b"}, {"host": ""}, {"host": "-x"}, {"port": "25"}, {"port": 0},
    {"port": True}, {"port": 70_000}, {"tls": "ssl"}, {"tls": None}, {"user": "oaw"}, {"password_env": "P"},
    {"user": "a\nb", "password_env": "P"}, {"user": "", "password_env": "P"},
])  # fmt: skip
def test_addresses_and_fields_that_are_not_what_they_say(bad: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        check_email({**BASE, **bad})
    with pytest.raises(ConfigError):
        parse_config({"database": "x.db", "notifications": [{**BASE, **bad}], "services": {}})


# --- an alert, end to end -------------------------------------------------------------------------------------------


def test_an_alert_reaches_the_mailbox_with_what_the_other_channels_say(
    tmp_path: Path, history_data: Any, sinks: Any
) -> None:
    sink, attack = sinks("starttls", users={"oaw": PASSWORD}), window("scanner", 40)
    write(tmp_path, (END, attack), base=history_data)
    email = {**BASE, "port": sink.port, "ca": str(CERT), "user": "oaw", "password_env": "P",
             "events": ["alert.created", "alert.approved", "alert.closed"]}  # fmt: skip
    c = Core(parse_config(conf(tmp_path, notifications=[email])), {"P": PASSWORD})
    s = c.cfg.services["shop"]
    _load_at_once(c, s, END)
    write(tmp_path, (END, attack))
    _, pid = c.process(s, END)
    assert pid and c.notify_pending() == 0
    (got,) = sink.messages
    p = c._message(c.db.proposal(pid))
    title, lines, rule_text = compose(p, c.compile_rule(p))
    m = got["mail"]
    assert m["Subject"] == f"OAW alert.created: {title}" and m["X-OAW-Event"] == "alert.created"
    text = m.get_body(("plain",)).get_content()
    assert all(line in text for line in lines) and rule_text in text and "Deploy to:" in text
    assert (
        re.fullmatch("[0-9a-f]{32}", m["X-OAW-Delivery"]) and m["Message-ID"] == f"<{m['X-OAW-Delivery']}@example.com>"
    )
    # no client address and no sample path, as in every other channel
    assert not {str(e["ip"]) for e in attack} & set(re.findall(r"[\w.:-]+", text))
    # a failure is retried with the same identifier, and what happens afterwards arrives when asked for
    c.approve(pid, "ana", "seen")
    sink.refuse = ("soc@example.com",)
    assert c.notify_pending() == 1 and len(sink.messages) == 1
    sink.refuse = ()
    assert c.notify_pending() == 0
    c.resolve(pid, "legitimate", "ana", "it was a partner")
    assert c.notify_pending() == 0
    assert [x["mail"]["X-OAW-Event"] for x in sink.messages] == ["alert.created", "alert.approved", "alert.closed"]
    assert "legitimate" in sink.messages[2]["mail"].get_body(("plain",)).get_content()
    assert len({x["mail"]["Message-ID"] for x in sink.messages}) == 3
    assert isinstance(create_channels([email], {"P": PASSWORD})[0], EmailChannel)


def test_a_server_that_answers_a_byte_at_a_time_is_hung_up_on(monkeypatch: Any) -> None:
    monkeypatch.setattr(mail, "DEADLINE", 1.0)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    stop = threading.Event()

    def drip() -> None:
        conn, _ = listener.accept()
        with conn, contextlib.suppress(OSError):
            while not stop.wait(0.2):
                conn.sendall(b"2")  # a greeting that never ends

    thread = threading.Thread(target=drip, daemon=True)
    thread.start()
    cfg = check_email({"type": "email", "host": "127.0.0.1", "port": listener.getsockname()[1], "tls": "none",
                       "allow_plain": True, "from": "oaw@example.org", "to": ["soc@example.org"]})  # fmt: skip
    began = time.monotonic()
    try:
        with pytest.raises(ExternalServiceError):
            EmailChannel(cfg, {}, Network(("127.0.0.0/8",))).notice("t", ["x"])
        assert time.monotonic() - began < 10
    finally:
        stop.set()
        listener.close()
        thread.join(5)
