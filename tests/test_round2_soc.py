"""Findings 20 to 27 of the review of 0.6.0: what a SOC needs to work with the alerts."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from centinela import queries
from centinela.compilers import compile_rule
from centinela.config import parse_config
from centinela.deploy import deploy_block, lines
from centinela.inventory import Inventory, soc_config
from centinela.model import Rule
from centinela.notifications import compose
from centinela.service import Centinela, priority, signature_of
from centinela.sources import OpenSearch
from centinela.store import EXPIRED, Store
from tests.test_review_cycle import Waf, proposes, set_up  # noqa: F401
from tests.test_server import PASSWORD, SetupSession
from tests.test_server import set_up as soc_server

DATA = {
    "shifts": [{"field": "asn", "value": 64500, "before": 0.0, "now": 0.7}],
    "signals": {"errors": True},
    "measurements": {"requests": 10, "clients": 2, "pct_4xx": 50.0},
    "reason": "no combination covers the attack without touching legitimate traffic",
    "reason_code": "no_safe_combination",
}
FULL = {
    "cloudflare": {"zone_name": "shop.example"},
    "aws": {"account_id": "123456789012", "web_acl": "a", "scope": "REGIONAL", "region": "eu-west-1"},
    "azure_fd": {"subscription": "prod", "resource_group": "rg", "policy": "P"},
    "akamai": {"security_config": "c", "security_policy": "p", "contract": "C-1"},
    "f5_xc": {"tenant": "t", "namespace": "n", "load_balancer": "l"},
}


def server_with_alert(
    tmp_path: Path, extra: str = "", target: dict[str, str] | None = None
) -> tuple[SetupSession, str]:
    m = soc_server(tmp_path, extra=extra)
    db = m.db()
    inv = Inventory(db)
    inv.add_connection("acme", "s", "splunk", {"url": "https://s.example"})
    inv.add_service("acme", "web", {"connection": "s", "waf": "aws", "source": {"query": "search x"},
                                    **({"target": target} if target else {})})  # fmt: skip
    pid = db.create_proposal("acme/web", 600, "alert_with_rule", "x", Rule.of({"asn": 64500}),
                             {**DATA, "coverage": 1.0, "collateral_upper": 0.0}, tenant="acme")  # fmt: skip
    db.close()
    return m, pid


@pytest.fixture
def ready(tmp_path: Path) -> Iterator[tuple[SetupSession, str]]:
    m, pid = server_with_alert(tmp_path, target=FULL["aws"])
    yield m, pid
    m.soc.halt()


def test_20_notifications_link_to_the_console_in_the_clients_language(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    inv = Inventory(db)
    inv.add_tenant("acme", "ACME", language="es")
    cfg = soc_config(parse_config({"mode": "soc", "public_url": "https://soc.example/"}), db)
    c = Centinela(cfg, {}, store=db)
    pid = db.create_proposal("acme/web", 600, "alert_without_rule", "x", None, DATA, tenant="acme")
    message = c._message(db.proposal(pid))
    title, body, _ = compose(message, None)
    text = "\n".join([*body, *lines(message["deploy_to"], "es")])
    assert "Posible ataque" in title and f"https://soc.example/#alert/{pid}" in text
    assert "centinela approve" not in text and "ninguna combinación" in text.lower() and "Cliente: ACME" in text


def test_22_approving_needs_a_reason_and_keeps_the_ticket(ready: tuple[SetupSession, str]) -> None:
    m, pid = ready
    ana = m.nav("ana")
    path = f"/api/proposals/{pid}/decide"
    assert ana.post(path, {"action": "approve"})[1]["code"] == "reason_required"
    assert ana.post(path, {"action": "approve", "reason": "seen", "ticket": "CHG-9"})[0] == 200
    assert ana.post(path, {"action": "mark_applied"})[1]["code"] == "reason_required"
    assert ana.post(path, {"action": "mark_applied", "reason": "done"})[0] == 200
    history = ana.get(f"/api/proposals/{pid}")[1]["history"]
    assert history[0]["ticket"] == "CHG-9"
    assert "CHG-9" in m.nav("admin").raw("GET", "/api/report")[2]


def test_23_nothing_is_approved_without_saying_where(tmp_path: Path) -> None:
    m, pid = server_with_alert(tmp_path, target={"web_acl": "a"})
    try:
        status_code, r = m.nav("ana").post(f"/api/proposals/{pid}/decide", {"action": "approve", "reason": "x"})
        assert (status_code, r["code"]) == (422, "target_incomplete") and "Account ID" in r["error"]
    finally:
        m.soc.halt()


@pytest.mark.parametrize("waf", sorted(FULL))
def test_23_the_block_of_each_waf(waf: str) -> None:
    proposal = {"id": "0a1b2c3d", "rule": Rule.of({"asn": 1}), "status": "pending"}
    common = {"client": "c", "domain": "d", "waf": waf, "waf_name": waf, "action": "log", "direct": False, "hours": 24}
    zone = "a" * 32 if waf == "cloudflare" else ""
    block = deploy_block(zone=zone, target=FULL[waf], proposal=proposal, **common)
    assert block["missing"] == [] and block["rule_name"] == "centinela-0a1b2c3d"
    assert ".;" not in "\n".join(lines(block))
    assert deploy_block(zone="", target={}, proposal=proposal, **common)["missing"]
    empty = deploy_block(zone=zone, target={}, proposal={"id": "1", "rule": None}, **common)
    assert empty["minimal"] and not empty["fields"] and not empty["missing"]


def test_23_azure_keeps_the_identifier() -> None:
    rule = compile_rule(Rule.of({"asn": 1}), "azure_fd", name="centinela-0a1b2c3d", hours=1, options=None, end=None)
    assert "0a1b2c3d" in rule.body


def test_24_priority_tells_alerts_apart() -> None:
    sensitive = {"sensitive_path": True, "errors": True}
    assert priority(True, None, sensitive, {"share_pct": 30}) == 1
    assert priority(True, None, {"many_paths": True}, {"share_pct": 15}) == 2
    assert priority(True, None, {"sensitive_path": True}, {"share_pct": 5}) == 2
    assert priority(False, None, {"errors": True}, {"share_pct": 4}) == 3
    assert priority(True, "benign", sensitive, {"share_pct": 90}) == 3


def test_25_the_same_attacker_is_one_alert_even_if_other_shares_move(base: Any) -> None:
    from centinela.engine import analyze
    from centinela.evaluation import table
    from centinela.simulator import PATHS, SENSITIVE, window

    seen = {signature_of(analyze(table(window("scanner", s)), base, sensitive=SENSITIVE)) for s in range(5)}
    assert PATHS and len(seen) == 1, seen


def test_25_a_rule_added_by_hand_is_reminded_and_filtered(ready: tuple[SetupSession, str]) -> None:
    m, pid = ready
    ana = m.nav("ana")
    for action in ("approve", "mark_applied"):
        assert ana.post(f"/api/proposals/{pid}/decide", {"action": action, "reason": "x"})[0] == 200
    db = m.db()
    later = int(time.time()) + 3 * 86_400
    db.expire_approved(later)
    db.db.execute("UPDATE proposals SET notified=1")
    assert db.remind_withdrawals(later + 86_400) == [pid] and db.remind_withdrawals(later + 86_400) == []
    assert db.proposal(pid)["notified"] == 0 and db.proposal(pid)["status"] == EXPIRED
    db.close()
    assert [p["id"] for p in ana.get("/api/queue?withdraw=manual")[1]["proposals"]] == [pid]


def test_27_opensearch_asks_only_for_what_it_uses_and_both_field_forms() -> None:
    asked: list[dict[str, Any]] = []

    class Http:
        def json(self, method: str, path: str, body: Any = None) -> Any:
            asked.append(body)
            return {"hits": {"hits": []}}

    source = queries.query("opensearch", "normalized", "waf-*", "a.example")
    cfg = {**source, "index": "waf-*", "columns": ["path", "@timestamp"]}
    list(OpenSearch(cfg, Http()).read(0, 600))  # type: ignore[arg-type]
    body = json.dumps(asked[0])
    assert asked[0]["_source"] == ["@timestamp", "path"]
    assert '{"term": {"host": "a.example"}}' in body and '{"term": {"host.keyword": "a.example"}}' in body
    assert PASSWORD and EXPIRED and Waf


def test_20_the_server_without_an_address_does_not_send_to_the_command_line() -> None:
    p = {"id": "0a1b2c3d", "service": "acme/web", "status": "pending", "decision": "alert_with_rule", "rule": "r",
         "reminders": 0, "data": {**DATA, "coverage": 1.0, "collateral_upper": 0.0}}  # fmt: skip
    rule = compile_rule(Rule.of({"asn": 64500}), "cloudflare")
    assert "centinela approve" in "\n".join(compose(p, rule)[1])
    text = "\n".join(compose({**p, "console": True, "language": "es"}, rule)[1])
    assert "centinela approve" not in text and "consola" in text


def test_21_a_service_that_stops_being_watched_is_told_once(set_up: Any) -> None:  # noqa: F811
    c, _, _ = set_up()
    name = next(iter(c.cfg.services))
    codes = lambda: [n["message"]["code"] for n in c.db.unsent_notices()]
    c.check_health(1_000_000, {name: "error"})
    c.check_health(1_000_060, {name: "error"})
    c.check_health(1_000_120, {})  # back within the hour: not yet
    assert codes() == ["notice_service_error"]
    c.check_health(1_003_700, {})
    assert codes() == ["notice_service_error", "notice_service_back"]
