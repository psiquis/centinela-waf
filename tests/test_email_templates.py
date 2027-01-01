"""Mail written from a template, with copies, and several of them for one client."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from typing import Any

import pytest

from oaw import templates
from oaw.errors import ConfigError, public_message
from oaw.mail import Style, build, check_email
from oaw.model import Rule
from oaw.notifications import channel_key
from tests.smtp_sink import CERT, Sink
from tests.test_channels import _channels, soc  # noqa: F401  (a fixture)
from tests.test_email_channel import BASE, channel

ALERT = {
    "id": "1a2b3c4d", "service": "acme/shop", "status": "pending", "decision": "alert_with_rule",
    "link": "https://soc.example.com/#alert/1a2b3c4d",
    "data": {"measurements": {"requests": 1234, "share_pct": 12.5}},
    "deploy_to": {"client": "ACME", "domain": "shop.example.com", "waf_name": "Cloudflare"},
    "rule": Rule.of({"asn": 64500, "path": "/login", "method": "POST"}),
}  # fmt: skip


@pytest.fixture
def sink() -> Iterator[Sink]:
    s = Sink("none")
    yield s
    s.close()


def values(**more: Any) -> dict[str, str]:
    return templates.values_of({**ALERT, **more}, "alert.created", "A title", ["one", "two"], "(rule)", ["where"])


def test_every_variable_has_a_value_and_a_sample() -> None:
    assert set(values()) == set(templates.VARIABLES) == set(templates.sample("ACME", "t", "x"))
    v = values()
    assert (v["client"], v["domain"], v["asn"], v["method"], v["path"]) == (
        "ACME", "shop.example.com", "64500", "POST", "/login"
    )  # fmt: skip
    assert (v["requests"], v["share"], v["details"]) == ("1234", "12.5%", "one\ntwo")
    assert v["ja4"] == "" and v["user_agent"] == ""  # what the alert does not have is empty, not "None"
    bare = templates.values_of({"id": "x"}, "e", "t", [], "", [])
    assert bare["domain"] == bare["requests"] == bare["share"] == bare["method"] == ""


def test_replaced_once_and_never_as_markup() -> None:
    v = {"client": "<b>{{domain}}</b>", "domain": "example.com"}
    assert templates.render("{{client}} {{ domain }}", v) == "<b>{{domain}}</b> example.com"
    assert templates.render("<p>{{client}}</p>", v, escape=True) == "<p>&lt;b&gt;{{domain}}&lt;/b&gt;</p>"


@pytest.mark.parametrize(
    "text, wrong",
    [("{{ip}}", "{{ip}}"), ("{{ client.upper }}", "{{"), ("{{ client | safe }}", "{{"), ("{% if x %}", ""),
     ("a {{", "{{"), ("}} b", "}}"), ("{{client}} {x} {{domain}}", ""), ("body { color: red }", "")],
)  # fmt: skip
def test_only_names_that_exist(text: str, wrong: str) -> None:
    assert templates.unknown(text) == wrong
    if wrong:
        with pytest.raises(ConfigError) as e:
            check_email({**BASE, "body": text})
        assert wrong in public_message(e.value)


def test_message_from_the_templates() -> None:
    style = Style(
        to=("soc@example.com",), cc=("boss@example.com",), bcc=("hidden@example.com",), reply_to="help@example.com",
        from_name="SOC, Example Ltd.", subject="[{{client}}] {{method}} {{path}} ({{alert_id}})",
        body="Client: {{client}}\n{{details}}\n{{link}}", html="<h1>{{title}}</h1><p>{{domain}}</p>",
    )  # fmt: skip
    m = build("oaw@example.com", style, "alert.created", "A title", ["x"], "", "d" * 32, values())
    assert str(m["Subject"]) == "[ACME] POST /login (1a2b3c4d)"
    assert str(m["From"]) == '"SOC, Example Ltd." <oaw@example.com>'
    assert str(m["To"]) == "soc@example.com" and str(m["Cc"]) == "boss@example.com"
    assert str(m["Reply-To"]) == "help@example.com" and m["Bcc"] is None
    assert "hidden@example.com" not in m.as_string()
    text, page = m.get_body(("plain",)).get_content(), m.get_body(("html",)).get_content()  # type: ignore[union-attr]
    assert text == "Client: ACME\none\ntwo\nhttps://soc.example.com/#alert/1a2b3c4d\n"
    assert page.strip() == "<h1>A title</h1><p>shop.example.com</p>"
    # a notice about the server has no alert to fill a template with: the standard message
    notice = build("oaw@example.com", style, "notice", "Disk full", ["x"], "", "e" * 32)
    assert str(notice["Subject"]) == "OAW notice: Disk full" and "<h1>" not in notice.as_string()


def test_a_value_cannot_add_a_header_or_markup() -> None:
    style = Style(to=("soc@example.com",), subject="{{title}}", html="<p>{{title}}</p>", body="{{title}}")
    v = templates.values_of(ALERT, "e", "x\r\nBcc: evil@example.com <script>", [], "", [])
    m = build("oaw@example.com", style, "e", "t", [], "", "d" * 32, v)
    assert m["Bcc"] is None and "\n" not in str(m["Subject"])
    assert "<script>" not in m.get_body(("html",)).get_content()  # type: ignore[union-attr]


def test_a_subject_that_renders_empty_gets_the_standard_one() -> None:
    m = build("a@example.com", Style(to=("b@example.com",), subject="{{ja4}}"), "e", "t", [], "", "d" * 32, values())
    assert str(m["Subject"]) == "OAW e: t"


def test_copies_receive_it_and_blind_ones_are_not_named(sink: Sink) -> None:
    ch = channel(sink, cc=["boss@example.com"], bcc=["hidden@example.com"], subject="{{client}}")
    ch.test("ACME", "t", "text", "d" * 32)
    (got,) = sink.messages
    assert got["to"] == ["soc@example.com", "boss@example.com", "hidden@example.com"]
    assert b"hidden@example.com" not in got["raw"] and str(got["mail"]["Subject"]) == "ACME"


@pytest.mark.parametrize(
    "bad",
    [{"cc": ["soc@example.com"]}, {"bcc": ["SOC@example.com"]}, {"cc": "a@example.com"}, {"bcc": ["x"]},
     {"to": [f"u{i}@b.example" for i in range(11)], "cc": [f"v{i}@b.example" for i in range(10)]},
     {"name": "Soc"}, {"name": "a" * 33}, {"name": "-a"}, {"name": 7}, {"reply_to": "Evil <a@b.example>"},
     {"subject": "a\nBcc: x@y.example"}, {"subject": "s" * 201}, {"from_name": "a\r\nb"}, {"from_name": "n" * 101},
     {"body": "b" * 10_001}, {"html": "h" * 30_001}, {"body": "a\x00b"}, {"html": ["x"]}],
)  # fmt: skip
def test_what_is_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        check_email({**BASE, **bad})


def test_empty_optional_keys_are_dropped() -> None:
    cfg = check_email({**BASE, "cc": [], "bcc": None, "name": "", "subject": "", "body": "", "reply_to": ""})
    assert not {"cc", "bcc", "name", "subject", "body", "reply_to"} & set(cfg)
    assert check_email({**BASE, "body": "a\r\nb\tc"})["body"] == "a\nb\tc"


def test_the_key_of_a_channel_does_not_change_without_a_name() -> None:
    plain = check_email(dict(BASE))
    assert channel_key("tenant", {**plain, "subject": "x"}) == channel_key("tenant", plain)
    assert channel_key("tenant", {**plain, "name": "boss"}) == channel_key("tenant", plain) + ":boss"


def test_several_mail_notifications_of_one_client(soc: Any) -> None:  # noqa: F811
    admin, sink = soc.nav("admin"), Sink("starttls", {"oaw": "smtp-pass-only-for-tests"})
    (soc.folder / "ca").mkdir(exist_ok=True)
    shutil.copy(CERT, soc.folder / "ca" / "smtp.pem")
    try:
        base = {"type": "email", "host": "127.0.0.1", "port": sink.port, "tls": "starttls", "ca": "smtp.pem",
                "from": "oaw@example.com", "user": "oaw", "password": "smtp-pass-only-for-tests"}  # fmt: skip
        team = {**base, "name": "soc", "to": ["soc@example.com"]}
        owner = {**base, "name": "client", "to": ["owner@example.com"], "bcc": ["audit@example.com"],
                 "subject": "Aviso para {{client}}", "body": "Hola.\n\n  {{details}}", "events": ["alert.created"]}  # fmt: skip
        assert admin.post("/api/tenants/acme", {"notifications": [team, owner]}) == (200, {"ok": True})
        stored = _channels(soc)
        assert [a["name"] for a in stored] == ["soc", "client"] and stored[1]["body"] == "Hola.\n\n  {{details}}"
        assert len({a["password_env"] for a in stored}) == 2
        shown = admin.get("/api/tenants")[1]["tenants"][0]["notifications"]
        assert shown[1]["bcc"] == ["audit@example.com"] and shown[1]["subject"] == owner["subject"]
        for a in soc.nav("ana").get("/api/tenants")[1]["tenants"][0]["notifications"]:
            assert not {"to", "cc", "bcc", "subject", "body", "html", "reply_to"} & set(a)
        # the test of one goes only through that one, with its template
        status, r = admin.post("/api/tenants/acme/notifications/email/test", {"name": "client"})
        assert status == 200 and r["ok"], r
        (got,) = sink.messages
        assert got["to"] == ["owner@example.com", "audit@example.com"]
        assert str(got["mail"]["Subject"]).startswith("Aviso para ")
        assert admin.post("/api/tenants/acme/notifications/email/test", {"name": "nobody"})[0] == 404
        assert admin.post("/api/tenants/acme/notifications/email/test")[0] == 404  # which one?
        # saved again without passwords: each keeps its own; a wrong variable or a repeated name is refused
        again = [{k: v for k, v in a.items() if k != "password"} for a in (team, owner)]
        assert admin.post("/api/tenants/acme", {"notifications": again})[0] == 200
        assert [a["password_env"] for a in _channels(soc)] == [a["password_env"] for a in stored]
        for bad, code in (
            ([team, {**owner, "name": "soc"}], "one_channel_per_type"),
            ([{**owner, "subject": "{{ip}}"}], "email_variable_unknown"),
            ([{**owner, "name": "../x"}], "email_field_not_valid"),
            ([{**team, "name": f"n{i}"} for i in range(6)], "email_too_many"),
        ):
            status, r = admin.post("/api/tenants/acme", {"notifications": bad})
            assert status == 422 and r["code"] == code, (code, r)
        # removing one leaves the other
        assert admin.post("/api/tenants/acme", {"notifications": [again[0]]})[0] == 200
        assert [a["name"] for a in _channels(soc)] == ["soc"]
    finally:
        sink.close()


def test_the_longest_client_and_name_still_fit_a_variable(soc: Any) -> None:  # noqa: F811
    admin, client, name = soc.nav("admin"), "c" * 40, "n" * 32
    assert admin.post("/api/tenants", {"id": client, "name": "Long"})[0] == 200
    mail = {"type": "email", "name": name, "host": "127.0.0.1", "from": "oaw@example.com", "to": ["a@example.com"],
            "user": "oaw", "password": "p" * 12}  # fmt: skip
    status, r = admin.post(f"/api/tenants/{client}", {"notifications": [mail]})
    assert status == 200, r
