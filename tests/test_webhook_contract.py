"""The generic webhook is a contract (docs/webhook.md): what the documents and the examples say is run here."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from oaw.cli import _load_at_once
from oaw.config import parse_config
from oaw.notifications import DEFAULT_EVENTS, EVENTS, LIFECYCLE_EVENTS, WEBHOOK_SCHEMA, Remote, event_of
from oaw.service import Core
from oaw.simulator import window
from oaw.store import EXPIRED, PENDING
from tests.conftest import END, Server
from tests.test_service import conf, write

ROOT = Path(__file__).parent.parent
DOC = (ROOT / "docs/webhook.md").read_text()
SCHEMA = json.loads((ROOT / "docs/webhook.schema.json").read_text())
EXAMPLES = ROOT / "examples/integrations"
KEY = "a-signing-key-only-for-tests"
ALERT_EVENTS = ["alert.created", "alert.reminder", "alert.expired", "rule.expired", "rule.withdrawal_due"]
DAY = 86_400

_TYPES: dict[str, Callable[[Any], bool]] = {
    "object": lambda v: isinstance(v, dict), "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str), "null": lambda v: v is None, "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
}  # fmt: skip
_KNOWN = {"$schema", "$id", "$defs", "title", "description", "type", "const", "enum", "required", "properties",
          "additionalProperties", "items", "oneOf", "$ref", "minimum", "maximum"}  # fmt: skip


def problems(value: Any, schema: Mapping[str, Any], where: str = "$") -> list[str]:
    """The part of JSON Schema that docs/webhook.schema.json uses, and no more: a keyword this does not know fails."""
    if unknown := set(schema) - _KNOWN:
        return [f"{where}: the validator of the tests does not know {sorted(unknown)}"]
    if "$ref" in schema:
        return problems(value, SCHEMA["$defs"][schema["$ref"].removeprefix("#/$defs/")], where)
    out: list[str] = []
    if "oneOf" in schema:
        fits = [not problems(value, s, where) for s in schema["oneOf"]]
        if sum(fits) != 1:
            out.append(f"{where}: fits {sum(fits)} of oneOf, wanted 1")
    kinds = schema.get("type")
    if kinds and not any(_TYPES[k](value) for k in ([kinds] if isinstance(kinds, str) else kinds)):
        return [*out, f"{where}: {value!r} is not {kinds}"]
    if "const" in schema and value != schema["const"]:
        out.append(f"{where}: {value!r} is not {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{where}: {value!r} is not one of {schema['enum']}")
    number = isinstance(value, int | float) and not isinstance(value, bool)
    if number and (value < schema.get("minimum", value) or value > schema.get("maximum", value)):
        out.append(f"{where}: {value} is out of range")
    if isinstance(value, dict):
        out += [f"{where}: {k} is missing" for k in schema.get("required", ()) if k not in value]
        known = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            out += [f"{where}: {k} is not expected" for k in value if k not in known]
        for k, sub in known.items():
            if k in value:
                out += problems(value[k], sub, f"{where}.{k}")
    if isinstance(value, list) and "items" in schema:
        for i, x in enumerate(value):
            out += problems(x, schema["items"], f"{where}[{i}]")
    return out


class Sent:
    """What really went out, in order: every request of a pass, and the traffic that caused it."""

    def __init__(self, requests: list[dict[str, Any]], events: list[dict[str, Any]], bodies: dict[str, Any]):
        self.requests, self.traffic, self.other = requests, events, bodies
        self.by_event = {p["json"]["event"]: p for p in requests}


@pytest.fixture(scope="module")
def sent(tmp_path_factory: pytest.TempPathFactory, history_data: Any) -> Iterator[Sent]:
    """One alert taken through its whole life against a real HTTP server, with a signed webhook as only channel."""
    d, server, attack = tmp_path_factory.mktemp("contract"), Server(), window("scanner", 40)
    write(d, (END, attack), base=history_data)
    cfg = conf(d, reminder_hours=4, notifications=[{"type": "webhook", "url_env": "U", "signature_env": "F"}])
    c = Core(parse_config(cfg), {"U": server.url + "/hook?t=1", "F": KEY})
    try:
        s = c.cfg.services["shop"]
        _load_at_once(c, s, END)
        write(d, (END, attack))
        _, pid = c.process(s, END)
        assert pid and c.notify_pending() == 0
        assert c.db.remind(pid, END + 5 * 3600, 4 * 3600) and c.notify_pending() == 0
        c.approve(pid, "ana", "seen in the SIEM")
        c._mark_manually(pid, True, "ana", "")
        assert c.db.expire_approved(int(time.time()) + 2 * DAY) == [pid] and c.notify_pending() == 0
        assert c.db.remind_withdrawals(int(time.time()) + 4 * DAY) == [pid] and c.notify_pending() == 0
        c.db.add_notice("", {"code": "notice_service_error", "params": {"service": "shop"}, "message": "shop fails"})
        assert c.notify_pending() == 0
        p = c._message(c.db.proposal(pid))
        other = {k: Remote({"type": k, "url_env": "U"}, {"U": "https://hooks.example/x"}) for k in ("teams", "slack")}
        bodies = {k: (ch._body(p, None), _notice_of(ch)) for k, ch in other.items()}
        yield Sent(list(server.requests), attack, bodies)
    finally:
        c.db.close()
        server.http.shutdown()
        server.http.server_close()


def _notice_of(channel: Remote) -> dict[str, Any]:
    out: list[dict[str, Any]] = []
    channel.publish = out.append  # type: ignore[method-assign]
    channel.notice("[Open Autonomous WAF] server", ["shop fails"])
    return out[0]


def _signed(p: Mapping[str, Any]) -> tuple[str, str, bytes]:
    return p["headers"]["X-Oaw-Date"], p["headers"]["X-Oaw-Signature"], p["body"].encode()


# --- the body ----------------------------------------------------------------------------------------------------


def test_every_event_is_sent_once_and_in_order(sent: Sent) -> None:
    # the alert of this walk is approved, so it never ends as "alert.expired": that one has its own test below
    walked = [e for e in ALERT_EVENTS if e != "alert.expired"]
    assert [p["json"]["event"] for p in sent.requests] == [*walked, "notice"]
    # a channel that does not choose gets what it always got: nothing of what happens to the alert afterwards
    assert set(DEFAULT_EVENTS) == {*ALERT_EVENTS, "notice"} and set(EVENTS) == {*DEFAULT_EVENTS, *LIFECYCLE_EVENTS}
    assert all(p["json"]["schema"] == WEBHOOK_SCHEMA == 1 for p in sent.requests)
    assert all(p["path"] == "/hook?t=1" and p["headers"]["Content-Type"] == "application/json" for p in sent.requests)


def test_real_bodies_fit_the_published_schema(sent: Sent) -> None:
    for p in sent.requests:
        assert problems(p["json"], SCHEMA) == [], p["json"]["event"]
    alert, notice = SCHEMA["$defs"]["alert"], SCHEMA["$defs"]["notice"]
    # the schema names every field that is sent: a new one has to be written down there and in the document
    assert set(sent.by_event["alert.created"]["json"]) == set(alert["required"]) == set(alert["properties"])
    assert set(sent.by_event["notice"]["json"]) == set(notice["required"]) == set(notice["properties"])


def test_the_schema_refuses_what_is_not_the_contract(sent: Sent) -> None:
    good = sent.by_event["alert.created"]["json"]
    assert problems({**good, "schema": 2}, SCHEMA) and problems({**good, "priority": 7}, SCHEMA)
    assert problems({k: v for k, v in good.items() if k != "event"}, SCHEMA)
    assert problems({**good, "detail": "one line"}, SCHEMA) and problems({**good, "neutral_rule": {"ip": "x"}}, SCHEMA)
    assert problems({**sent.by_event["notice"]["json"], "detail": [1]}, SCHEMA)
    assert problems({**good, "more": 1}, SCHEMA) == []  # additions are allowed: readers ignore what they do not know


def test_what_each_event_carries(sent: Sent) -> None:
    created, reminder = sent.by_event["alert.created"]["json"], sent.by_event["alert.reminder"]["json"]
    expired, due = sent.by_event["rule.expired"]["json"], sent.by_event["rule.withdrawal_due"]["json"]
    assert len({x["id"] for x in (created, reminder, expired, due)}) == 1 and re.fullmatch("[0-9a-f]{8}", created["id"])
    assert (created["tenant"], created["service"], created["status"]) == ("local", "shop", "pending")
    assert created["decision"] == "alert_with_rule" and created["priority"] in (1, 2, 3) and created["expires"] is None
    assert created["waf"] == "cloudflare" and "cf.bot_management.ja4" in created["rule"] and created["neutral_rule"]
    assert created["window_start"] == END and created["link"] is None and created["deploy_to"]["waf"] == "cloudflare"
    assert reminder["status"] == "pending" and reminder["rule"] == created["rule"]
    for late in (expired, due):
        assert late["status"] == "expired" and late["rule"] is None and isinstance(late["expires"], int)
        assert late["neutral_rule"] == created["neutral_rule"]
    notice = sent.by_event["notice"]["json"]
    assert re.fullmatch("[0-9a-f]{32}", notice.pop("delivery"))
    assert notice == {"schema": 1, "event": "notice", "type": "notice", "title": "[Open Autonomous WAF] server",
                      "detail": ["shop fails"]}  # fmt: skip


def test_the_event_follows_the_message() -> None:
    p = {"status": PENDING, "reminders": 0}
    assert event_of(p) == "alert.created" and event_of({**p, "status": "approved"}) == "alert.created"
    assert event_of({**p, "reminders": 2}) == "alert.reminder"
    assert event_of({"status": EXPIRED, "reminders": 3, "expires": 1_800_000_000}) == "rule.expired"
    # an alert that grew old without a decision never had a rule in force
    assert event_of({"status": EXPIRED, "reminders": 0, "expires": None}) == "alert.expired"
    assert event_of({"status": EXPIRED, "reminders": 3, "expires": 1, "withdraw_due": True}) == "rule.withdrawal_due"


def test_teams_and_slack_are_as_before(sent: Sent) -> None:
    (teams, teams_notice), (slack, slack_notice) = sent.other["teams"], sent.other["slack"]
    for body in (teams, teams_notice):
        assert set(body) == {"type", "attachments"} and body["type"] == "message"
        (card,) = body["attachments"]
        assert set(card) == {"contentType", "content"}
        assert set(card["content"]) == {"type", "$schema", "version", "body"}
    for body in (slack, slack_notice):
        assert set(body) == {"text", "blocks"}
        assert {b["type"] for b in body["blocks"]} <= {"header", "section", "context"}
    for body in (teams, teams_notice, slack, slack_notice):
        text = json.dumps(body)
        assert '"schema"' not in text and '"event"' not in text and "alert.created" not in text


# --- what does not leave -----------------------------------------------------------------------------------------


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def test_no_address_path_or_secret_leaves(sent: Sent) -> None:
    clients = {str(e["ip"]) for e in sent.traffic}
    paths = {str(e["path"]) for e in sent.traffic if e["path"].count("/") > 1 or len(e["path"]) > 12}
    assert len(clients) > 1 and paths
    for p in sent.requests:
        said = list(_strings(p["json"]))
        text = "\n".join(said)
        assert not clients & set(re.findall(r"[\w.:-]+", text)), p["json"]["event"]
        assert not [x for x in paths if x in text], p["json"]["event"]
        assert KEY not in text and "/hook" not in text and "127.0.0.1" not in text
        assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)  # nothing shaped like an IPv4 address
    data = sent.by_event["alert.created"]["json"]["data"]
    assert "sample_paths" not in data["context"] and isinstance(data["context"]["ips"], int)


def test_the_document_names_every_field_and_event(sent: Sent) -> None:
    for event in EVENTS:
        assert f"`{event}`" in DOC, event
    for body in (sent.by_event["alert.created"]["json"], sent.by_event["notice"]["json"]):
        for field in body:
            assert f"| `{field}` |" in DOC, field
    assert "Not sent today" not in DOC  # what 0.10 said of the events that now exist


# --- the signature -----------------------------------------------------------------------------------------------


def _block(language: str) -> str:
    (code,) = re.findall(rf"```{language}\n(.*?)```", DOC, re.S)
    return str(code)


@pytest.fixture(scope="module")
def doc_verify() -> Callable[..., bool]:
    """The Python example of the document, as it is written there."""
    space: dict[str, Any] = {}
    exec(compile(_block("python"), "docs/webhook.md", "exec"), space)  # noqa: S102 - it is our own document
    return space["verify"]  # type: ignore[no-any-return]


def _script_verify() -> Callable[..., bool]:
    space: dict[str, Any] = {"__name__": "verify_signature"}
    source = (EXAMPLES / "generic/verify_signature.py").read_text()
    exec(compile(source, "verify_signature.py", "exec"), space)  # noqa: S102 - it is our own example
    return space["verify"]  # type: ignore[no-any-return]


@pytest.mark.parametrize("which", ["document", "script"])
def test_the_python_example_verifies_what_is_sent(sent: Sent, doc_verify: Callable[..., bool], which: str) -> None:
    verify = doc_verify if which == "document" else _script_verify()
    for p in sent.requests:
        date, signature, body = _signed(p)
        assert verify(KEY.encode(), date, signature, body, now=int(date) + 5), p["json"]["event"]
        assert not verify(b"another key", date, signature, body, now=int(date))
        assert not verify(KEY.encode(), date, signature, body + b" ", now=int(date))
        assert not verify(KEY.encode(), str(int(date) + 1), signature, body, now=int(date))
        assert not verify(KEY.encode(), date, signature, body, now=int(date) + 301)  # a replay
        assert not verify(KEY.encode(), date, signature, body, now=int(date) - 301)
        assert verify(KEY.encode(), date, signature, body, max_age=DAY, now=int(date) + 301)
        reparsed = json.dumps(json.loads(body)).encode()  # written again, it is another body
        assert reparsed == body or not verify(KEY.encode(), date, signature, reparsed, now=int(date))
    for bad in ("", "x", "１２３", "-1", "1e3", " 1", "9" * 13, "9" * 5_000):  # the last one must not raise either
        assert not verify(KEY.encode(), bad, "sha256=00", b"{}", now=0)
    # no key is not a key: a signature anyone can make with nothing is never good
    forged = "sha256=" + hmac.new(b"", b"100.{}", hashlib.sha256).hexdigest()
    assert not verify(b"", "100", forged, b"{}", now=100)
    assert not verify(KEY.encode(), "100", "sha256=ñ", b"{}", now=100) and not verify(
        KEY.encode(), "100", "", b"{}", now=100
    )


def test_the_signature_is_the_one_the_document_describes(sent: Sent) -> None:
    date, signature, body = _signed(sent.by_event["alert.created"])
    assert body.decode() == json.dumps(json.loads(body), ensure_ascii=False)  # sent as built
    assert signature == "sha256=" + hmac.new(KEY.encode(), f"{date}.".encode() + body, hashlib.sha256).hexdigest()
    assert abs(int(date) - time.time()) < 600


def test_the_bytes_sent_are_the_bytes_signed(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    """The body is written once. If the client wrote it again by its own rules, every receiver would refuse it the
    day the two ways of writing it stopped agreeing: here they do not agree, and it still verifies."""
    from oaw import http as http_module

    class Other:
        @staticmethod
        def dumps(value: Any, **_: Any) -> str:
            return json.dumps(value, ensure_ascii=True, indent=1, sort_keys=True)

        loads = staticmethod(json.loads)
        JSONDecodeError = json.JSONDecodeError

    monkeypatch.setattr(http_module, "json", Other)
    channel = Remote(
        {"type": "webhook", "url_env": "U", "signature_env": "F", "allow_http": True},
        {"U": server.url + "/x", "F": KEY},
    )
    body = {"schema": 1, "event": "notice", "title": "señal: 攻撃 €", "detail": ["ñ", "z", {"b": 1, "a": 2}]}
    channel.publish(body)
    got = server.requests[0]
    date, signature, raw = got["headers"]["X-Oaw-Date"], got["headers"]["X-Oaw-Signature"], got["body"].encode()
    assert raw == json.dumps(body, ensure_ascii=False).encode() and "señal: 攻撃 €".encode() in raw
    assert signature == "sha256=" + hmac.new(KEY.encode(), f"{date}.".encode() + raw, hashlib.sha256).hexdigest()
    assert got["headers"]["Content-Type"] == "application/json" and got["json"] == body


def test_without_a_key_nothing_is_signed(server: Server) -> None:
    channel = Remote({"type": "webhook", "url_env": "U", "allow_http": True}, {"U": server.url + "/x"})
    channel.notice("t", ["l"])
    assert {k.lower() for k in server.requests[0]["headers"] if k.lower().startswith("x-oaw")} == {"x-oaw-delivery"}


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_the_javascript_example_verifies_what_is_sent(sent: Sent, tmp_path: Path) -> None:
    date, signature, body = _signed(sent.by_event["alert.created"])
    cases = [
        [KEY, date, signature, body.decode(), int(date) + 5, True], [KEY, date, signature, body.decode(), int(date) + 301, False],
        ["another key", date, signature, body.decode(), int(date), False], [KEY, date, signature, body.decode() + " ", int(date), False],
        [KEY, "x", signature, body.decode(), int(date), False], [KEY, date, "sha256=00", body.decode(), int(date), False],
        [KEY, date, None, body.decode(), int(date), False],
        ["", "100", "sha256=" + hmac.new(b"", b"100.{}", hashlib.sha256).hexdigest(), "{}", 100, False],
        [None, "100", "sha256=00", "{}", 100, False],
        [KEY, "9" * 5000, signature, body.decode(), int(date), False], [KEY, None, signature, body.decode(), int(date), False],
    ]  # fmt: skip
    harness = (
        "\nconst cases = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));\n"
        "const got = cases.map(([k, d, s, b, now]) => verify(k, d, s, Buffer.from(b, 'utf8'), 300, now));\n"
        "console.log(JSON.stringify(got));\n"
    )
    (tmp_path / "v.js").write_text(_block("javascript") + harness)
    (tmp_path / "cases.json").write_text(json.dumps(cases, ensure_ascii=False))
    r = subprocess.run(["node", "v.js", "cases.json"], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [c[-1] for c in cases]


# --- the examples ------------------------------------------------------------------------------------------------


def _run_script(args: list[str], body: bytes, key: str | None = KEY) -> subprocess.CompletedProcess[bytes]:
    script = str(EXAMPLES / "generic/verify_signature.py")
    env = {"PATH": "/usr/bin:/bin", **({"OAW_WEBHOOK_KEY": key} if key is not None else {})}
    return subprocess.run([sys.executable, "-I", script, *args], input=body, capture_output=True, env=env, timeout=60)


def test_verify_signature_script(tmp_path: Path) -> None:
    body = json.dumps({"schema": 1, "event": "notice", "título": "ñ"}, ensure_ascii=False).encode()
    date = str(int(time.time()))
    signature = "sha256=" + hmac.new(KEY.encode(), date.encode() + b"." + body, hashlib.sha256).hexdigest()
    args = ["--date", date, "--signature", signature]
    assert _run_script(args, body).returncode == 0
    (tmp_path / "body.json").write_bytes(body)
    assert _run_script([*args, str(tmp_path / "body.json")], b"").returncode == 0
    assert _run_script(args, body + b"\n").returncode == 1
    assert _run_script(args, body, key="another").returncode == 1
    old = str(int(date) - 3600)
    stale = "sha256=" + hmac.new(KEY.encode(), old.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert _run_script(["--date", old, "--signature", stale], body).returncode == 1
    assert _run_script(["--date", old, "--signature", stale, "--max-age", "7200"], body).returncode == 0
    r = _run_script(args, body, key=None)
    assert r.returncode == 2 and KEY.encode() not in r.stdout + r.stderr
    assert _run_script(["--date", date], body).returncode == 2


def _n8n() -> dict[str, Any]:
    return json.loads((EXAMPLES / "n8n/oaw-alerts.workflow.json").read_text())  # type: ignore[no-any-return]


def test_n8n_workflow_is_well_formed() -> None:
    flow = _n8n()
    nodes = {n["name"]: n for n in flow["nodes"]}
    assert len(nodes) == len(flow["nodes"]) and len({n["id"] for n in flow["nodes"]}) == len(nodes)
    for n in flow["nodes"]:
        assert {"id", "name", "type", "typeVersion", "position", "parameters"} <= set(n), n["name"]
        assert "credentials" not in n  # whoever imports it chooses theirs
    kinds = [n["type"] for n in flow["nodes"]]
    for needed in ("webhook", "code", "respondToWebhook", "if", "slack", "emailSend"):
        assert f"n8n-nodes-base.{needed}" in kinds, needed
    for origin, outputs in flow["connections"].items():
        assert origin in nodes
        assert all(link["node"] in nodes for output in outputs["main"] for link in output)
    hook = next(n for n in flow["nodes"] if n["type"].endswith(".webhook"))
    assert hook["parameters"]["httpMethod"] == "POST" and hook["parameters"]["options"]["rawBody"] is True
    assert flow.get("active") is False and KEY not in json.dumps(flow)


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_n8n_code_node_verifies_what_is_sent(sent: Sent, tmp_path: Path) -> None:
    """The code of the node, run outside n8n with what the Webhook node would hand it. It is not a test of n8n."""
    code = next(n for n in _n8n()["nodes"] if n["type"].endswith(".code"))["parameters"]["jsCode"]
    date, signature, body = _signed(sent.by_event["alert.created"])
    harness = """
const [codeFile, casesFile] = process.argv.slice(2);
const fs = require('fs');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const node = new AsyncFunction('$input', '$env', 'require', fs.readFileSync(codeFile, 'utf8'));
(async () => {
  const out = [];
  for (const c of JSON.parse(fs.readFileSync(casesFile, 'utf8'))) {
    const item = { json: { headers: c.headers }, binary: { data: {} } };
    const self = { helpers: { getBinaryDataBuffer: async () => Buffer.from(c.body, 'utf8') } };
    try {
      const r = await node.call(self, { first: () => item }, { OAW_WEBHOOK_KEY: c.key }, require);
      out.push(r[0].json.event);
    } catch (e) { out.push('refused'); }
  }
  console.log(JSON.stringify(out));
})();
"""
    good = {"x-oaw-date": date, "x-oaw-signature": signature}  # sent seconds ago
    then = str(int(date) - 3600)
    old = "sha256=" + hmac.new(KEY.encode(), then.encode() + b"." + body, hashlib.sha256).hexdigest()
    cases = [
        {"key": KEY, "headers": good, "body": body.decode()},
        {"key": "another", "headers": good, "body": body.decode()},
        {"key": KEY, "headers": good, "body": body.decode() + " "},
        {
            "key": KEY,
            "headers": {"x-oaw-date": then, "x-oaw-signature": old},
            "body": body.decode(),
        },  # well signed, an hour ago
        {"key": KEY, "headers": {}, "body": body.decode()},
        {"key": "", "headers": good, "body": body.decode()},
    ]
    for name, text in (
        ("node.js", code),
        ("harness.js", harness),
        ("cases.json", json.dumps(cases, ensure_ascii=False)),
    ):
        (tmp_path / name).write_text(text)
    r = subprocess.run(
        ["node", "harness.js", "node.js", "cases.json"], cwd=tmp_path, capture_output=True, text=True, timeout=60
    )
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == ["alert.created", "refused", "refused", "refused", "refused", "refused"]


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_n8n_drops_a_repeated_delivery(tmp_path: Path) -> None:
    nodes = {n["name"]: n for n in _n8n()["nodes"]}
    harness = """
const [codeFile] = process.argv.slice(2);
const code = require('fs').readFileSync(codeFile, 'utf8');
const memory = {};
const run = (ids) => new Function('$input', '$getWorkflowStaticData', code)(
  { all: () => ids.map((delivery) => ({ json: { delivery } })) }, () => memory).map((x) => x.json.delivery || null);
console.log(JSON.stringify([run(['a', 'b']), run(['a']), run(['c', 'c']), run([undefined]), run([undefined])]));
"""
    (tmp_path / "node.js").write_text(nodes["Drop repeats"]["parameters"]["jsCode"])
    (tmp_path / "harness.js").write_text(harness)
    r = subprocess.run(["node", "harness.js", "node.js"], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [["a", "b"], [], ["c"], [None], [None]]


def test_the_examples_promise_nothing_they_cannot() -> None:
    for name in ("xsoar/README.md", "n8n/README.md"):
        text = (EXAMPLES / name).read_text()
        assert "not been tested" in text.lower() or "untested" in text.lower(), name
    assert "requires 0.10" in (EXAMPLES / "xsoar/README.md").read_text().lower()
    for name in ("xsoar/README.md", "n8n/README.md", "generic/README.md"):
        for link in re.findall(r"\]\((?!https?://|#)([^)#]+)", (EXAMPLES / name).read_text()):
            assert (EXAMPLES / name).parent.joinpath(link).exists(), f"{name}: {link}"
    for link in re.findall(r"\]\((?!https?://|#)([^)#]+)", DOC):
        assert (ROOT / "docs" / link).exists(), link
