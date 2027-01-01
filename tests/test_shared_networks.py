"""Traffic from very few addresses and from shared exits: what the alert says besides the rule."""

from __future__ import annotations

from typing import Any

import pytest

from oaw import engine
from oaw.brief import brief_of, stored_data
from oaw.model import Normalizer, Traffic, WindowBuilder
from oaw.networks import NETWORKS, SHARED_EGRESS

USUAL = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"


def history(*rows: tuple[int, str, str, int]) -> Traffic:
    """Rows (network, User-Agent token, method, requests)."""
    return Traffic.from_rows([(USUAL, asn, f"|{ua}|", method, "/api/", n, 0, 0, 0) for asn, ua, method, n in rows])


def attack_window(asn: int, addresses: int) -> Traffic:
    c = WindowBuilder(Normalizer(["/api/"]), per_record=True)
    visit: dict[str, Any] = {"asn": 64496, "ja4": "", "ua": "Firefox/", "method": "GET", "status": 200}
    for i in range(700):
        c.add_event(visit | {"ja4": USUAL, "ip": f"v{i % 200}", "path": "/api/x"})
    for i in range(377):
        bad = {"asn": asn, "ua": "Chrome/", "ip": f"a{i % addresses}", "path": f"/s{i}", "status": 404}
        c.add_event(visit | bad)
    return c.traffic()


BASE = history((64496, "Firefox/", "GET", 300_000), (13335, "Chrome/", "GET", 60), (13335, "Safari/", "GET", 40))


def analysed(asn: int, addresses: int, base: Traffic = BASE) -> tuple[engine.Result, dict[str, Any]]:
    res = engine.analyze(attack_window(asn, addresses), base)
    stored = {"data": stored_data(res) | {"facts": {"history_days": 7}}, "decision": res.decision, "rule": res.rule}
    return res, brief_of(stored | {"brief": None})


def test_a_rule_on_a_shared_exit_says_what_it_does_to_that_network() -> None:
    res, brief = analysed(13335, 2)
    assert res.rule and res.rule.as_dict()["asn"] == 13335 and res.recommendation == "rate_limit"
    assert res.network["shared_egress"] and res.network["history_requests"] == 100
    assert res.network["matched_pct"] == 60.0 and res.network["sets_apart"] == []
    assert "Cloudflare" in brief["impact"] and "60%" in brief["impact"] and "shared exit" in brief["impact"]
    assert "no condition sets this traffic apart" in brief["impact"]
    assert brief["rule_rationale"].startswith("It comes from very few addresses (2)")
    assert any("shared exit" in x["point"] and x["side"] == "against" for x in brief["evidence"])


def test_a_network_that_sent_nothing_is_said_to_be_unknown() -> None:
    res, brief = analysed(64999, 2)
    assert res.rule and res.network == {"asn": 64999, "history_requests": 0, "shared_egress": False}
    assert "sent nothing in the last 7 days" in brief["impact"] and "shared exit" not in brief["impact"]


@pytest.mark.parametrize(("addresses", "recommended"), [(5, "rate_limit"), (6, ""), (60, "")])
def test_the_limit_per_address_comes_first_only_for_very_few(addresses: int, recommended: str) -> None:
    res, _ = analysed(64999, addresses)
    assert res.recommendation == recommended


def test_the_list_of_shared_exits_is_short_and_named() -> None:
    assert sorted(SHARED_EGRESS) == [13335, 36183, 54113] and all(asn in NETWORKS for asn in SHARED_EGRESS)
