from __future__ import annotations

import http.client
import json
import threading
import time
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from centinela import engine, wizard
from centinela.cloudflare import Analytics, Cloudflare
from centinela.config import load, parse_config, read_secrets
from centinela.demo_account import DOMAINS, DemoAccount
from centinela.engine import Result
from centinela.errors import ConfigError, ExternalServiceError, SourceError
from centinela.llm import LLM
from centinela.panel import Panel, create_server
from centinela.service import Centinela
from centinela.simulator import PATHS, SENSITIVE

SHOP, BLOG = "a" * 32, "b" * 32
NOW = 1_800_000_000 // 600 * 600 + 300


@pytest.fixture(scope="module")
def tally() -> Iterator[DemoAccount]:
    c = DemoAccount(NOW, by_window=60)
    yield c
    c.close()


def api(c: DemoAccount, token: str = "demo") -> Cloudflare:
    return Cloudflare(token, c.url, pause=0)


def choice(c: DemoAccount, *zones: str, **more: Any) -> dict[str, Any]:
    return {
        "waf": "cloudflare", "siem": {"type": "cloudflare", "url": c.url, "pause": 0}, "cloudflare_url": c.url,
        "domains": [{"id": z, "name": DOMAINS[z][0], "plan": DOMAINS[z][1]} for z in zones],
        "paths": PATHS, "sensitive": SENSITIVE, "apply": True, "secrets": {"CLOUDFLARE_TOKEN": "demo"}, **more,
    }  # fmt: skip


def test_zones_and_token(tally: DemoAccount) -> None:
    assert [z.name for z in api(tally).zones()] == ["blog.example", "customers.example", "shop.example"]
    with pytest.raises(ExternalServiceError) as e:
        api(tally, "other").zones()
    assert e.value.status_code == 403


def test_analytics_splits_full_pages(tally: DemoAccount) -> None:
    f = tally.attack
    integer = list(Analytics(api(tally), SHOP, True).read(f, f + 600))
    tally.page = 300
    try:
        split = list(Analytics(api(tally), SHOP, True).read(f, f + 600))
        tally.page = 5
        with pytest.raises(SourceError, match="per minute"):
            list(Analytics(api(tally), SHOP, True).read(f, f + 600))
    finally:
        tally.page = 10_000
    total = len(tally.events(SHOP, f))
    assert sum(x["n"] for x in integer) == sum(x["n"] for x in split) == total


def test_ja4_only_if_the_plan_provides_it(tally: DemoAccount) -> None:
    with pytest.raises(SourceError, match="ja4"):
        list(Analytics(api(tally), BLOG, True).read(tally.attack, tally.attack + 600))
    cfg, _ = wizard.build(choice(tally, SHOP, BLOG), "x.db")
    shop, blog = cfg["services"]["shop-example"], cfg["services"]["blog-example"]
    assert "ja4" in shop["conditions"] and shop["waf_options"] == {"action": "log"}
    assert "ja4" not in blog["conditions"] and blog["waf_options"] == {"action": "managed_challenge"}


def test_from_choice_to_rule_in_cloudflare(tally: DemoAccount, tmp_path: Path) -> None:
    path = tmp_path / "centinela.toml"
    cfg, sec = wizard.build(choice(tally, SHOP, BLOG), str(tmp_path / "c.db"))
    wizard.save(path, cfg, sec)
    assert path.stat().st_mode & 0o077 == 0 and "demo" not in path.read_text().split("[services")[0]
    env = read_secrets(path)
    assert env["CLOUDFLARE_TOKEN"] == "demo"
    c = Centinela(load(path, env), env)
    pids = {}
    for s in c.cfg.services.values():
        assert c.backfill(s, 7, NOW - 600) == 1008
        decision, pids[s.name] = c.process(s, tally.attack)
        assert decision == engine.ALERT_WITH_RULE
    pid = pids["shop-example"]
    c.approve(pid, "ana", "public", apply=True)
    assert [r["ref"] for r in tally.rules[SHOP]] == [f"centinela_{pid}"]
    assert tally.rules[SHOP][0]["action"] == "log" and c.db.proposal(pid)["applied"]["zone"] == SHOP
    # repeating does not duplicate, and on expiry it is withdrawn on its own
    api(tally).apply_rule(SHOP, f"centinela_{pid}", "x", "log", "x")
    assert len(tally.rules[SHOP]) == 1
    c.db.expire_approved(int(time.time()) + 25 * 3600)
    assert c.withdraw_expired() == 0 and tally.rules[SHOP] == [] and c.db.to_withdraw() == []
    assert [x["action"] for x in c.db.audit(pid)] == ["approved", "applying", "applied", "expired", "withdrawn"]


def test_cloudflare_failure_can_be_retried(tally: DemoAccount, tmp_path: Path) -> None:
    cfg, sec = wizard.build(choice(tally, BLOG), str(tmp_path / "c.db"))
    c = Centinela(parse_config(cfg), sec)
    s = c.cfg.services["blog-example"]
    c.backfill(s, 7, NOW - 600)
    _, pid = c.process(s, tally.attack)
    assert pid
    c._appliers[("cloudflare", "")] = api(tally, "expired")
    with pytest.raises(ExternalServiceError):
        c.approve(pid, "ana", "", apply=True)
    assert c.db.proposal(pid)["status"] == "approved" and not c.db.proposal(pid)["applied"]
    c._appliers.clear()
    c.approve(pid, "ana", "", apply=True)
    c.db.review(pid, "rejected", "ana", "it was a customer")
    c._appliers[("cloudflare", "")] = api(tally, "expired")
    assert c.withdraw_expired() == 1 and len(tally.rules[BLOG]) == 1  # it is not considered withdrawn
    c._appliers.clear()
    assert c.withdraw_expired() == 0 and tally.rules[BLOG] == []


def test_apply_must_be_enabled(tally: DemoAccount, tmp_path: Path) -> None:
    cfg, sec = wizard.build(choice(tally, SHOP, apply=False), str(tmp_path / "c.db"))
    assert not Centinela(parse_config(cfg), sec).can_apply("shop-example")


@pytest.mark.parametrize(("waf", "kind", "extra"), [
    ("aws", "splunk", {}), ("f5_xc", "opensearch", {"user": "u"}), ("akamai", "xsiam", {"key_id": "3"}),
])  # fmt: skip
def test_other_siems_and_wafs(tmp_path: Path, waf: str, kind: str, extra: dict[str, str]) -> None:
    e = {"waf": waf, "domains": [{"name": "www.example.com"}], "secrets": {"SIEM_SECRET": "s"},
         "siem": {"type": kind, "url": "https://siem.example.com", "index": "waf_logs", **extra},
         "model": {"mode": "mixed", "local": "qwen4"}}  # fmt: skip
    cfg, sec = wizard.build(e, str(tmp_path / "c.db"))
    assert tomllib.loads(wizard.to_toml(cfg)) == cfg
    c = Centinela(parse_config(cfg), {**sec, "ANTHROPIC_API_KEY": "k"})
    assert c.source(c.cfg.services["www-example-com"])
    assert c.llm and c.llm.debate and c.llm.judge.kind == "anthropic" and c.llm.analyst.kind == "ollama"
    for bad_value in ({"index": 'waf" | delete'}, {"index": ""}):
        with pytest.raises(ConfigError, match="index"):
            wizard.build({**e, "siem": {**e["siem"], **bad_value}}, "x")
    with pytest.raises(ConfigError, match="domain"):
        wizard.build({**e, "domains": [{"name": 'x.com" OR 1'}]}, "x")


def test_debate_with_two_models(server: Any) -> None:
    def r(p: dict[str, Any]) -> tuple[int, Any]:
        text = json.dumps(
            {"verdict": "unsure", "explanation": "habla " + ("Claude" if "messages" in p["path"] else "Qwen")}
        )
        if p["path"] == "/v1/messages":
            return 200, {"content": [{"type": "thinking", "thinking": "x"}, {"type": "text", "text": text}]}
        return 200, {"message": {"content": text}}

    server.responds = r
    judge = {"type": "anthropic", "model": "claude", "url": server.url, "secret_env": "K", "effort": "high"}
    o = LLM(
        {"type": "ollama", "model": "q", "url": server.url, "debate": True, "judge": judge}, {"K": "k"}
    ).give_opinion(Result("x"))
    assert o.explanation == "habla Claude" and [x[1] for x in o.debate] == ["habla Qwen"] * 2
    last = server.requests[-1]["json"]
    assert last["output_config"]["effort"] == "high" and "analyst_1" in last["messages"][0]["content"]


@pytest.fixture
def web(tmp_path: Path) -> Iterator[tuple[Panel, int]]:
    p = Panel(tmp_path / "centinela.toml", demo=True)
    s = create_server(p, 0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield p, s.server_address[1]
    p._stop.set()
    p._wake.set()
    s.shutdown()
    s.server_close()
    if p._thread:
        p._thread.join(30)
    p.account.close()


def ask(port: int, method: str, path: str, body: Any = None, **hdr: str) -> tuple[int, dict[str, str], str]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request(
        method,
        path,
        json.dumps(body) if body is not None else None,
        {k.replace("_", "-"): v for k, v in hdr.items()},
    )
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()


def test_panel_closed_to_strangers(web: tuple[Panel, int]) -> None:
    p, port = web
    inside = {"Cookie": f"centinela={p.session}"}
    assert ask(port, "GET", "/")[0] == 403 and ask(port, "GET", "/?key=mala")[0] == 403
    assert ask(port, "GET", "/api/status", Cookie="centinela=mala")[0] == 403
    # another website pointing its domain to 127.0.0.1, and another website trying to send a form
    assert ask(port, "GET", "/api/status", Host="malo.example", **inside)[0] == 403
    assert ask(port, "POST", "/api/zones", {}, **inside)[0] == 403
    status_code, hdr, _ = ask(port, "GET", f"/?key={p.key}")
    assert status_code == 303 and "HttpOnly; SameSite=Strict" in hdr["Set-Cookie"]
    status_code, hdr, html = ask(port, "GET", "/", **inside)
    assert status_code == 200 and "default-src 'none'" in hdr["Content-Security-Policy"] and "NONCE" not in html
    assert "innerHTML" not in html


def test_panel_end_to_end(web: tuple[Panel, int]) -> None:
    p, port = web
    hdr = {"Cookie": f"centinela={p.session}", "X_Centinela": "1"}

    def sends(path: str, d: Any) -> tuple[int, Any]:
        status_code, _, text = ask(port, "POST", f"/api/{path}", d, **hdr)
        return status_code, json.loads(text)

    zones = sends("zones", {})[1]
    e = {"waf": "cloudflare", "siem": {"type": "cloudflare"}, "domains": [z for z in zones if z["id"] == SHOP],
         "paths": PATHS, "sensitive": SENSITIVE, "apply": True}  # fmt: skip
    assert sends("test", e)[1]["requests"] > 100
    assert sends("test", {**e, "domains": []}) == (
        422,
        {"error": "choose at least one domain", "code": "choose_domain", "params": {}},
    )
    assert sends("save", e)[0] == 200
    status: dict[str, Any] = {}
    for _ in range(240):
        status = json.loads(ask(port, "GET", "/api/status", **hdr)[2])
        if status.get("proposals"):
            break
        time.sleep(0.5)
    proposal = status["proposals"][0]
    assert proposal["domain"] == "shop.example" and proposal["can_apply"]
    assert sends("decide", {"id": proposal["id"], "action": "apply", "person": "", "reason": "x"})[0] == 422
    assert sends("decide", {"id": proposal["id"], "action": "apply", "person": "ana", "reason": "x"})[0] == 200
    assert len(p.account.rules[SHOP]) == 1
    assert "demo" not in json.dumps(status["services"])  # the token does not come back to the browser
