"""Findings 1 to 11 of the review of 0.6.0: wrong results and lost detection."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from centinela import engine
from centinela.config import parse_config
from centinela.demo_account import TOKEN, DemoAccount
from centinela.engine import analyze
from centinela.evaluation import EXTENDED, base_of, table
from centinela.inventory import Inventory, soc_config
from centinela.model import Normalizer, Rule, WindowBuilder
from centinela.service import Centinela
from centinela.simulator import GO, PATHS, SENSITIVE, legit, window
from centinela.sources import FIELD_TEMPLATES
from centinela.store import APPROVED, EXPIRED, Store
from tests.conftest import END

DATA = Path(__file__).parent / "data"


def load_sql(path: Path, name: str) -> Store:
    db = sqlite3.connect(path)
    db.executescript((DATA / name).read_text())
    db.close()
    return Store(path)


def config(d: Path, **service: Any) -> Any:
    s = {"waf": "cloudflare", "paths": PATHS, "sensitive_paths": SENSITIVE, "delay_minutes": 0,
         "source": {"type": "file", "path": str(d / "t.jsonl")}, **service}  # fmt: skip
    return parse_config({"database": str(d / "c.db"), "services": {"shop": s}})


def write(d: Path, rows: list[tuple[int, dict[str, Any]]]) -> None:
    (d / "t.jsonl").write_text("".join(json.dumps({"time": t, **e}) + "\n" for t, e in rows))


# --- 1. migration ------------------------------------------------------------------


@pytest.mark.parametrize("dump", ["base_0_4_0.sql", "base_0_6_0.sql"])
def test_1_migrated_services_read_their_logs(tmp_path: Path, dump: str) -> None:
    db = load_sql(tmp_path / "m.db", dump)
    account = DemoAccount()
    try:
        inv = Inventory(db)
        for c in inv.connections("acme"):
            assert "fields" not in c["data"], c["id"]
        inv.update_connection("acme", "cf", {"url": account.url, "pause": 0})
        cfg = soc_config(
            parse_config({"mode": "soc", "database": str(tmp_path / "m.db"), "network": {"allowed": ["127.0.0.1"]}}), db
        )
        s = cfg.services["acme/tienda"]
        c = Centinela(cfg, {"CENT_ACME_CF": TOKEN, "CENT_ACME_SIEM": "x"}, store=db)
        read = c.read_window(s, account.attack)
        assert read.valid_count > 100 and not read.invalid
        if dump == "base_0_6_0.sql":
            # a service on a SIEM with the names of 0.4.0 keeps them
            assert cfg.services["acme/api"].field_names["method"] == "metodo"
            assert cfg.services["globex/blog"].field_names["method"] == "clientRequestHTTPMethodName"
    finally:
        account.close()
        db.close()


def test_1_a_splunk_service_of_0_4_0_keeps_the_spanish_names(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    raw = sqlite3.connect(path)
    raw.executescript((DATA / "base_0_4_0.sql").read_text())
    raw.execute(
        "INSERT INTO conexiones VALUES ('acme','siem','splunk','{\"url\": \"https://s.example\"}','CENT_ACME_SIEM',1)"
    )
    service = {
        "conexion": "siem",
        "waf": "cloudflare",
        "fuente": {"consulta": "search index=w | stats count AS n BY metodo"},
    }
    raw.execute("INSERT INTO servicios VALUES ('acme','api',?,1,1)", (json.dumps(service),))
    raw.commit()
    raw.close()
    db = Store(path)
    inv = Inventory(db)
    assert "fields" not in inv.connection("acme", "siem")["data"]
    assert inv.build("acme", "api", inv.service("acme", "api")["config"]).field_names["method"] == "metodo"
    db.close()


# --- 2. known actors and exceptions ------------------------------------------------

PARTNER = "t13d1111h2_abcdefabcdef_abcdefabcdef"
B2B = 64600


def _partner(n: int, seed: int) -> list[dict[str, Any]]:
    r = np.random.default_rng(seed)
    return [
        {"ip": f"b{r.integers(3)}", "asn": B2B, "ja4": PARTNER, "ua": "Java/17", "method": "GET",
         "path": f"/api/orders/{r.integers(10**6)}", "status": 200, "hostile": False}
        for _ in range(n)
    ]  # fmt: skip


@pytest.fixture(scope="module")
def busy_base(history_data: Any) -> Any:
    """A history in which one partner is 60 % of the traffic."""
    extra: list[tuple[int, dict[str, Any]]] = []
    for t in sorted({t for t, _ in history_data}):
        extra += [(t, e) for e in _partner(90, t % 100_000)]
    return base_of(history_data + extra)


@pytest.mark.parametrize("how", ["actor", "exception"])
def test_2_a_known_actor_does_not_distort_the_shares(busy_base: Any, how: str) -> None:
    actors = [{"asn": B2B, "ua": "", "note": "partner"}] if how == "actor" else []
    exceptions = [Rule.of({"asn": B2B})] if how == "exception" else []
    options: dict[str, Any] = {"sensitive": SENSITIVE, "exceptions": exceptions}
    quiet = window("quiet", 5)
    normal = table(quiet + _partner(int(len(quiet) * 1.5), 1), actors)
    res = analyze(normal, busy_base, **options)
    assert res.decision == engine.NO_ALERT and not res.shifts
    evs = window("scanner", 5)
    attacked = table(evs + _partner(int(len(evs) * 1.5), 2), actors)
    res = analyze(attacked, busy_base, **options)
    assert res.decision == engine.ALERT_WITH_RULE and res.rule and res.coverage > 0.8
    assert not attacked.mask(res.rule)[attacked.asn == B2B].any()


@pytest.mark.parametrize("how", ["actor", "exception"])
def test_2_a_surge_of_a_known_actor_raises_nothing(base: Any, how: str) -> None:
    actors = [{"asn": B2B, "ua": "", "note": "partner"}] if how == "actor" else []
    exceptions = [Rule.of({"asn": B2B})] if how == "exception" else []
    evs = window("quiet", 7)
    res = analyze(table(evs + _partner(len(evs) * 2, 3), actors), base, sensitive=SENSITIVE, exceptions=exceptions)
    assert res.decision == engine.NO_ALERT


# --- 3, 4, 5. history --------------------------------------------------------------


def _requests(path: str, n: int, *, asn: int = 64496) -> Any:
    norm = Normalizer(["/login", "/login/sso"])
    c = WindowBuilder(norm)
    for _ in range(n):
        c.add_event({"method": "POST", "path": path, "status": 200, "asn": asn, "ja4": GO, "ua": "x"})
    return c.traffic().aggregate()


def test_3_a_nested_sensitive_path_counts_the_same_in_history(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    with db.transaction():
        db.save_window("shop", END - 86_400, _requests("/login/sso", 40), "history", minutes=10)
    _, requests, _ = db.previous_volume("shop", END, 7, ["/login", "/login/sso"], minutes=10)
    assert requests["/login"] == [40] and requests["/login/sso"] == [40]
    db.close()


def test_4_windows_of_another_length_are_not_compared(tmp_path: Path) -> None:
    db = Store(tmp_path / "c.db")
    with db.transaction():
        for i in range(7 * 144):
            db.save_window("shop", END - (i + 1) * 600, _requests("/x", 10), "history", minutes=10)
    c = Centinela(config(tmp_path, window_minutes=60), {}, store=db)
    s = c.cfg.services["shop"]
    totals, _, _ = db.previous_volume("shop", END, 7, [], minutes=60)
    assert totals == []  # ten-minute windows say nothing about how much an hour brings
    assert db.previous_volume("shop", END, 7, [], minutes=10)[0]
    assert c.enough_baseline(s, END)  # seven days of history, whatever the length of the windows
    # no window of an hour is read on top of what is already stored
    pending = c.pending(s, END + 7_500)
    assert pending and pending[0] >= END
    assert c.pending(s, END + 3_900, days=1) == [END]
    db.close()


def test_5_an_expired_rule_stops_setting_traffic_aside(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    rule = Rule.of({"asn": 64999})
    with db.transaction():
        for i in range(48):
            db.save_window("shop", END - (48 - i) * 3600, _requests("/x", 10, asn=64999), "history", minutes=60)
        pid = db.create_proposal("shop", END - 48 * 3600, "alert_with_rule", "f", rule, {})
    db.review(pid, APPROVED, "ana", "scanner", END - 24 * 3600)
    for status in (APPROVED, EXPIRED):
        db.db.execute("UPDATE proposals SET status=? WHERE id=?", (status, pid))
        base = db.baseline("shop", END, 7)
        # the 24 hours during which the rule was in force stay out; what came after counts again
        assert base.n[base.mask(rule)].sum() == 240, status
    db.close()


# --- 6, 7, 8 -----------------------------------------------------------------------


@pytest.mark.parametrize("status", [0, "0", "000"])
def test_6_a_request_the_client_aborted_is_a_valid_record(status: Any) -> None:
    c = WindowBuilder(Normalizer([]))
    c.add_event({"method": "GET", "path": "/", "status": status})
    assert (c.valid_count, c.invalid) == (1, 0) and c.traffic().e4xx.sum() == 0


@pytest.mark.parametrize(
    ("limit", "records", "cause", "words"),
    [(1_000, 1_200, "volume", "volumetric"), (100_000, 50, "unreadable", "could not be read")],
)
def test_7_each_cause_of_an_unanalysed_window_has_its_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], limit: int, records: int, cause: str, words: str
) -> None:
    status: Any = 200 if cause == "volume" else "broken"
    write(tmp_path, [(END, {"method": "GET", "path": "/", "status": status})] * records)
    c = Centinela(config(tmp_path, max_events=limit), {})
    s = c.cfg.services["shop"]
    for _ in range(4):
        with pytest.raises(Exception, match="records"):
            c._watch(s, END + 600)
    c._watch(s, END + 600)
    (p,) = c.db.proposals("shop")
    assert p["data"]["cause"] == cause
    c.notify_pending()
    out = capsys.readouterr().out
    assert words in out and ("volumetric" in out) == (cause == "volume")
    c.db.close()


def test_8_a_long_stop_is_filled_on_any_pass(tmp_path: Path, history_data: Any) -> None:
    rows = list(history_data)
    later = [(END + 600 * i, e) for i in range(0, 3 * 144, 6) for e in legit(np.random.default_rng(i), 5)]
    write(tmp_path, rows + later)
    c = Centinela(config(tmp_path), {})
    s = c.cfg.services["shop"]
    c.backfill(s, 1, END)
    c._watch(s, END + 3 * 86_400)  # no start-up in between: the process stayed up while the SIEM was down
    got = sorted(c.db.processed(s.name, END, END + 3 * 86_400))
    assert got == list(range(END, END + 3 * 86_400, 600))
    c.db.close()


# --- 9, 10. false positives and over-specified rules -------------------------------

NEW_SCENARIOS = ("browser_update_broken_asset", "corporate_expired_passwords", "googlebot_recrawl")


@pytest.mark.parametrize("scenario", NEW_SCENARIOS)
@pytest.mark.parametrize("seed", range(3))
def test_9_legitimate_traffic_that_fails_gets_no_rule(base: Any, scenario: str, seed: int) -> None:
    r = np.random.default_rng(seed)
    n = int(r.integers(1200, 3200))
    events = legit(r, n) + EXTENDED[scenario][2](r, n)
    res = analyze(table(events), base, sensitive=SENSITIVE)
    assert res.rule is None, str(res.rule)


def test_9_crawler_protection_can_be_turned_off(base: Any) -> None:
    r = np.random.default_rng(1)
    events = legit(r, 2000) + EXTENDED["googlebot_recrawl"][2](r, 2000)
    assert analyze(table(events), base, sensitive=SENSITIVE, protect_crawlers=False).rule


@pytest.mark.parametrize("seed", range(5))
def test_10_a_rule_carries_no_condition_that_does_not_reduce_collateral(base: Any, seed: int) -> None:
    res = analyze(table(window("scanner", seed)), base, sensitive=SENSITIVE)
    assert res.rule
    rule = res.rule.as_dict()
    for name in ("ua", "method", "path"):
        if name in rule:
            without = Rule.of({k: v for k, v in rule.items() if k != name})
            assert base.n[base.mask(without)].sum() > base.n[base.mask(res.rule)].sum(), str(res.rule)


@pytest.mark.parametrize("seed", range(3))
def test_10_a_new_fingerprint_on_a_network_is_enough(base: Any, seed: int) -> None:
    events = [
        {**e, "ja4": "t13d0000h1_aaaaaaaaaaaa_bbbbbbbbbbbb"} if e["ja4"] == GO else e for e in window("scanner", seed)
    ]
    res = analyze(table(events), base, sensitive=SENSITIVE)
    assert res.rule and set(res.rule.as_dict()) <= {"ja4", "asn"}, str(res.rule)


# --- 11. sources without network or fingerprint ------------------------------------


@pytest.mark.parametrize("template", ["akamai", "aws_alb", "cloudfront", "azure_fd"])
def test_11_templates_say_what_they_cannot_do(tmp_path: Path, template: str) -> None:
    s = config(tmp_path, waf="akamai", conditions=["asn", "ua", "method"],
               source={"type": "file", "path": "x", "template": template}).services["shop"]  # fmt: skip
    codes = {w.code for w in s.limits}
    assert "no_waf_action" in codes or "waf_action" in FIELD_TEMPLATES[template]
    assert ("no_identity" in codes) == (template != "akamai")


def test_11_saving_a_service_says_what_it_cannot_do(tmp_path: Path) -> None:
    configuration = tmp_path / "c.toml"
    s = config(
        tmp_path,
        waf="akamai",
        conditions=["ua", "method"],
        source={"type": "file", "path": str(configuration), "template": "aws_alb"},
    ).services["shop"]
    assert "no_identity" in [w.code for w in s.limits]
