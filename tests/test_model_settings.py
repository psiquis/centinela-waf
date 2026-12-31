"""The model connections and the agents, as the console manages them."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from oaw import wizard
from oaw.config import load, parse_config
from oaw.errors import ConfigError
from oaw.inventory import ModelSettings, soc_config
from oaw.model import Rule
from oaw.panel import Panel, _describe
from oaw.review import waiting
from oaw.service import Core
from oaw.store import Store
from tests.test_review import NO_FIGURES, review, seen, written
from tests.test_server import PASSWORD, Browser, SetupSession, set_up

FILE = '[models.house]\nprovider = "ollama"\nurl = "http://127.0.0.1:9"\n[agents]\ntraffic = {connection = "house", model = "q"}\n'
LIST = "/api/models"
CONNECTIONS = "/api/models/connections"


class Admin(Browser):
    """An administrator who types the password again when changing the models."""

    def post(self, path: str, body: Any = None, **hdr: str) -> tuple[int, Any]:
        change = path.startswith(LIST) and not path.endswith("/test")
        return super().post(path, {**(body or {}), **({"current_password": PASSWORD} if change else {})}, **hdr)


def administrator(soc: SetupSession) -> Admin:
    n = Admin(soc.port)
    n.log_in("admin", PASSWORD)
    return n


@pytest.fixture
def soc(tmp_path: Path) -> Iterator[SetupSession]:
    m = set_up(tmp_path, extra=FILE)
    yield m
    m.soc.halt()


def test_only_administrators(soc: SetupSession) -> None:
    ana = soc.nav("ana")
    assert ana.get(LIST)[0] == ana.get(f"{LIST}/agents")[0] == ana.get(f"{CONNECTIONS}/house/models")[0] == 403
    for path in (
        CONNECTIONS,
        f"{CONNECTIONS}/house",
        f"{CONNECTIONS}/house/test",
        f"{CONNECTIONS}/house/remove",
        f"{LIST}/agents",
    ):
        assert ana.post(path, {})[0] == 403
    assert soc.nav().get(LIST)[0] == 401


def test_a_compatible_server_without_a_list(soc: SetupSession, server: Any) -> None:
    admin = administrator(soc)
    assert admin.post(CONNECTIONS, {"id": "own", "provider": "openai_compatible", "url": server.url})[0] == 200
    server.responds = lambda r: (404, {}) if r["method"] == "GET" else (
        200, {"choices": [{"finish_reason": "stop", "message": {"content": '{"ok": true}'}}]})  # fmt: skip
    assert admin.post(f"{CONNECTIONS}/own/test", {})[1]["code"] == "model_list_missing"
    status, r = admin.post(f"{CONNECTIONS}/own/test", {"model": "vendor/any-name:free"})
    assert status == 200 and r["models"] == [] and r["ping_ms"] >= 0
    agent = {"connection": "own", "model": "vendor/any-name:free"}
    agents = {"traffic": agent, "advocate": agent, "rule": agent, "writer": agent}
    assert admin.post(f"{LIST}/agents", {"agents": agents})[0] == 200
    assert admin.get(f"{LIST}/agents")[1]["agents"] == agents


def test_life_of_a_connection(soc: SetupSession, server: Any) -> None:
    admin = administrator(soc)
    status, r = admin.get(LIST)
    assert status == 200 and [p["id"] for p in r["providers"]] == [
        "anthropic",
        "openai",
        "openrouter",
        "xai",
        "deepseek",
        "openai_compatible",
        "ollama",
    ]
    assert r["roles"] == ["traffic", "advocate", "rule", "writer"] and (r["timeout_seconds"], r["budget_seconds"]) == (
        80,
        120,
    )
    assert (
        r["agents_source"] == "file"
        and r["agents"]["traffic"] == {"connection": "house", "model": "q"}
        and r["agents"]["writer"] is None
    )
    assert r["connections"] == [{
        "id": "house", "provider": "ollama", "url": "http://127.0.0.1:9", "allow_http": False, "ca": "", "has_secret": False,
        "read_only": True, "used_by": ["traffic"], "check": {"state": "unverified", "date": None}}]  # fmt: skip
    assert {p["id"]: p["recommended"] for p in r["presets"]} == {
        "hosted": True, "all_local": False, "mixed": False, "single": False}  # fmt: skip
    hosted = {p["id"] for p in r["providers"] if p["hosted"]}
    assert "ollama" not in hosted and "anthropic" in hosted

    key = "a-very-secret-key"
    new = {"id": "paid", "provider": "openai", "url": server.url, "secret": key}
    assert admin.post(CONNECTIONS, {**new, "secret": None})[1]["code"] == "model_secret_missing"
    assert admin.post(CONNECTIONS, {**new, "provider": "gpt"})[1]["code"] == "model_provider_not_valid"
    assert admin.post(CONNECTIONS, {**new, "url": "http://169.254.169.254", "allow_http": True})[0] in (422, 502)
    assert (
        admin.post(CONNECTIONS, {**new, "url": "http://10.0.0.9", "allow_http": True})[1]["code"]
        == "connection_not_allowed"
    )
    assert admin.post(CONNECTIONS, {**new, "id": "house"})[1]["code"] == "model_connection_exists"
    assert admin.post(CONNECTIONS, {**new, "model": "x"})[0] == 422
    assert admin.post(CONNECTIONS, new) == (200, {"ok": True, "id": "paid"})
    assert f"OAW_MODEL_PAID={key}" in (soc.folder / "secrets.env").read_text()
    shown = admin.get(LIST)[1]
    assert key not in json.dumps(shown) and "OAW_MODEL" not in json.dumps(shown)
    assert shown["connections"][1]["has_secret"] and not shown["connections"][1]["read_only"]

    server.responds = lambda p: (200, {"data": [{"id": "m2"}, {"id": "m1"}]} if p["method"] == "GET" else
                                 {"choices": [{"finish_reason": "stop", "message": {"content": '{"ok": true}'}}]})  # fmt: skip
    assert admin.get(f"{CONNECTIONS}/paid/models") == (200, {"models": ["m1", "m2"]})
    status, r = admin.post(f"{CONNECTIONS}/paid/test", {})
    assert status == 200 and r["ok"] and r["models"] == ["m1", "m2"] and r["ping_ms"] is None and r["list_ms"] >= 0
    assert admin.post(f"{CONNECTIONS}/paid/test", {"model": "m1"})[1]["ping_ms"] >= 0
    assert admin.get(LIST)[1]["connections"][1]["check"]["state"] == "verified"
    server.responds = lambda _: (401, {"error": key})
    status, r = admin.post(f"{CONNECTIONS}/paid/test", {})
    assert status == 502 and key not in json.dumps(r)
    assert admin.get(LIST)[1]["connections"][1]["check"]["state"] == "failing"

    # sending the key somewhere else asks for it again
    assert admin.post(f"{CONNECTIONS}/paid", {"url": "https://other.example"})[1]["code"] == "secret_again_required"
    assert admin.post(f"{CONNECTIONS}/paid", {"url": ""})[1]["code"] == "secret_again_required"
    assert admin.post(f"{CONNECTIONS}/paid", {"url": "", "secret": "another-key"}) == (200, {"ok": True})
    assert admin.get(LIST)[1]["connections"][1]["url"] == "https://api.openai.com/v1"
    assert "OAW_MODEL_PAID=another-key" in (soc.folder / "secrets.env").read_text()
    assert admin.post(f"{CONNECTIONS}/house", {"url": "https://x.example"})[1]["code"] == "model_connection_from_file"
    assert admin.post(f"{CONNECTIONS}/none", {})[0] == 404

    four = {
        "traffic": {"connection": "house", "model": "q"},
        "advocate": {"connection": "paid", "model": "m1"},
        "rule": None,
        "writer": None,
    }
    assert admin.post(f"{LIST}/agents", {"agents": {"traffic": None}})[1]["code"] == "agents_not_valid"
    assert admin.post(f"{LIST}/agents", {})[1]["code"] == "agents_not_valid"
    assert (
        admin.post(f"{LIST}/agents", {"agents": {**four, "rule": {"connection": "none", "model": "x"}}})[1]["code"]
        == "model_connection_missing"
    )
    assert (
        admin.post(f"{LIST}/agents", {"agents": {**four, "rule": {"connection": "paid", "model": ""}}})[1]["code"]
        == "model_name_not_valid"
    )
    assert admin.post(f"{LIST}/agents", {"agents": four}) == (200, {"ok": True})
    assert admin.get(f"{LIST}/agents")[1] == {"agents": four, "agents_source": "console"}
    db = soc.db()
    cfg = soc_config(soc.soc.api.live_cfg.base, db)
    assert (
        cfg.agents == four and cfg.models_from_web == {"paid"} and cfg.models["paid"]["secret_env"] == "OAW_MODEL_PAID"
    )
    db.close()
    assert admin.post(f"{CONNECTIONS}/paid/remove", {})[1]["code"] == "model_connection_in_use"
    assert (
        admin.post(f"{LIST}/agents", {"reset": True})[0] == 200
        and admin.get(f"{LIST}/agents")[1]["agents_source"] == "file"
    )
    assert admin.post(f"{CONNECTIONS}/paid/remove", {}) == (200, {"ok": True})
    assert "OAW_MODEL_PAID" not in (soc.folder / "secrets.env").read_text()
    entries = [x for x in admin.get("/api/audit")[1]["administration"] if x["object"].startswith(("model:", "agents:"))]
    assert {x["action"] for x in entries} == {"add", "change", "remove"} and "key" not in json.dumps(
        [x["detail"] for x in entries if "key=new" not in x["detail"]]
    )
    db = soc.db()
    assert any(n["message"]["code"] == "notice_models" for n in db.unsent_notices())
    db.close()


def test_an_agent_whose_connection_left_the_file(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    base = parse_config({"mode": "soc", "models": {"a": {"provider": "ollama"}}})
    chosen = {"traffic": {"connection": "a", "model": "m"}, "advocate": None, "rule": None, "writer": None}
    ModelSettings(db, base).assign(chosen)
    assert soc_config(base, db).agents == chosen
    assert not any(soc_config(parse_config({"mode": "soc"}), db).agents.values())
    # and a broken connection of the console does not stop the watch
    settings = ModelSettings(db, base)
    settings.add("b", {"provider": "openai"}, with_secret=True)
    settings.assign({**chosen, "rule": {"connection": "b", "model": "m"}})
    c = Core(soc_config(base, db), {}, store=db)
    assert c.panel and set(c.panel.agents) == {"traffic"} and set(c.panel.broken) == {"rule"}
    db.close()


def test_the_console_receives_the_brief_and_the_panel(soc: SetupSession) -> None:
    db = soc.db()
    data = {"shifts": [], "signals": {"errors": True}, "measurements": {"requests": 10, "clients": 2, "pct_4xx": 50.0}, "reason": "",
            "coverage": 0.9, "collateral_upper": 0.0}  # fmt: skip
    rule = Rule.of({"asn": 64500})
    old = db.create_proposal("acme/web", 600, "alert_with_rule", "x", rule, data, tenant="acme")
    running = db.create_proposal(
        "acme/web", 1200, "alert_with_rule", "y", rule, data, tenant="acme", panel=waiting(4_000_000_000)
    )
    done, _ = seen("aab", "")
    against = {
        **waiting(0),
        "deadline": None,
        **done,
        "verdict": "benign",
        "confidence": "low",
        "advises_against": True,
    }
    vetoed = db.create_proposal("acme/web", 1800, "alert_with_rule", "z", None, data, tenant="acme", panel=against,
                                brief={"headline": "From the model", "verdict": "benign", "confidence": "low", "source": {"kind": "model"}})  # fmt: skip
    db.close()
    ana = soc.nav("ana")
    rows = {p["id"]: p for p in ana.get("/api/queue")[1]["proposals"]}
    keys = (
        "headline",
        "rule_summary",
        "coverage",
        "verdict",
        "confidence",
        "verdict_source",
        "panel_state",
        "advises_against",
    )
    assert [rows[old][k] for k in keys] == [
        "50% of 10 requests end in a 4xx error, from 2 IPs",
        "ASN 64500",
        0.9,
        "attack",
        "low",
        "engine",
        None,
        False,
    ]
    assert (rows[running]["panel_state"], rows[running]["verdict_source"]) == ("running", "engine")
    assert [rows[vetoed][k] for k in keys] == ["From the model", "", None, "benign", "low", "panel", "done", True]
    detail = ana.get(f"/api/proposals/{old}")[1]
    assert detail["panel"] is None and detail["brief"]["source"]["kind"] == "engine" and detail["brief"]["impact"]
    assert ana.get(f"/api/proposals/{running}")[1]["panel"]["state"] == "running"


def test_metrics_of_the_reviewers(soc: SetupSession) -> None:
    db = soc.db()
    for i in range(31):
        panel, _ = seen("ab-", "")
        pid = db.create_proposal(
            "acme/web", 600 * i, "alert_without_rule", str(i), None, {"reason": ""}, tenant="acme", panel=panel
        )
        if i:
            db.review(pid, "handled_elsewhere", "ana", "x")
    db.close()
    ana = soc.nav("ana")
    out = ana.get("/api/metrics?tenant=acme")[1]["panel"]
    assert (out["reviewed_alerts"], out["needed"]) == (30, 30)
    assert out["reviewers"][0] == {"role": "traffic", "model": "m", "asked": 31, "answered": 31, "abstained": 0, "compared": 30,
                                   "agreed": 30, "unsure": 0, "median_latency_ms": 100, "weight": 1.5}  # fmt: skip
    assert [r["weight"] for r in out["reviewers"]] == [1.5, 0.5, 1.0] and out["reviewers"][2]["abstained"] == 31
    assert out["reviewers"][2]["median_latency_ms"] is None
    assert [r["weight"] for r in ana.get("/api/metrics")[1]["panel"]["reviewers"]] == [None] * 3
    assert ana.get("/api/metrics?since=4000000000")[1]["panel"]["reviewers"] == []


# --- the local panel -------------------------------------------------------------------

CHOICE = {"waf": "aws", "domains": [{"name": "www.example.com"}], "secrets": {"SIEM_SECRET": "s"},
          "siem": {"type": "splunk", "url": "https://siem.example.com", "index": "waf_logs"}}  # fmt: skip


def test_models_chosen_in_the_wizard(tmp_path: Path) -> None:
    def built(**model: Any) -> tuple[Any, dict[str, str]]:
        cfg, sec = wizard.build({**CHOICE, "model": model}, "x.db")
        saved = wizard.save(tmp_path / "oaw.toml", cfg, sec)
        assert load(tmp_path / "oaw.toml", {}).agents == saved.agents  # it survives the trip through the file
        return saved, sec

    assert _describe(built(mode="none")[0]) == {"agents": {}, "name": ""}
    assert _describe(built(mode="local", local="q")[0])["name"] == "q"
    assert _describe(built(mode="mixed", local="q", claude="c")[0])["name"] == "q, c"
    mixed = _describe(built(mode="mixed", local="q", claude="c")[0])["agents"]
    assert {r: a["provider"] for r, a in mixed.items()} == {
        "traffic": "ollama",
        "advocate": "anthropic",
        "rule": "ollama",
        "writer": "anthropic",
    }
    agents = {
        "traffic": {"connection": "here", "model": "q"},
        "advocate": {"connection": "xai", "model": "g"},
        "rule": None,
    }
    saved, sec = built(mode="agents", agents=agents, connections=[
        {"id": "here", "provider": "ollama", "url": "http://127.0.0.1:11434"}, {"id": "xai", "provider": "xai", "secret": "k1"}])  # fmt: skip
    assert sec["OAW_MODEL_XAI"] == "k1" and saved.models["xai"]["secret_env"] == "OAW_MODEL_XAI"
    assert saved.agents == {**agents, "writer": None}
    for wrong in (
        {"mode": "x"},
        {"mode": "local"},
        {"mode": "agents", "agents": {"traffic": {"connection": "no", "model": "q"}}},
    ):
        with pytest.raises(ConfigError):
            wizard.build({**CHOICE, "model": wrong}, "x.db")


def test_the_wizard_asks_a_provider_for_its_models(tmp_path: Path, server: Any) -> None:
    p = Panel(tmp_path / "oaw.toml")
    server.responds = lambda r: (
        200,
        {"models": [{"name": "q"}]} if r["path"] == "/api/tags" else {"data": [{"id": "g"}]},
    )
    assert p.models({"type": "ollama", "url": server.url}) == ["q"]
    assert p.models({"provider": "xai", "url": server.url, "secret": "k"}) == ["g"]
    assert server.requests[1]["headers"]["Authorization"] == "Bearer k"
    with pytest.raises(ConfigError):
        p.models({"type": "anthropic", "password": ""})


def test_answers_used_here_are_valid() -> None:
    assert json.loads(review())["verdict"] == "attack" and json.loads(written(**NO_FIGURES))["headline"]
