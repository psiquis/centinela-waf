"""Each rule answers for its own network and brief: what was measured for the one proposed does not carry over."""

from typing import Any

from oaw import choices
from oaw.brief import brief_of, written_by_engine
from oaw.model import Rule

PROPOSED, OTHER = {"ua": "curl/"}, {"ua": "python-requests/"}
SHARED = {"asn": 13335, "history_requests": 400, "shared_egress": True, "matched_pct": 12.0, "sets_apart": []}
ELSEWHERE = {"asn": 900, "history_requests": 100, "shared_egress": False}


def proposal(network: dict[str, Any] | None, option_network: dict[str, Any]) -> dict[str, Any]:
    option = {"rule": OTHER, "kind": "wider", "coverage_pct": 95.0, "collateral_pct_max": 2.0,
              "past_traffic_matched_pct": 1.2, "network": option_network}  # fmt: skip
    data: dict[str, Any] = {"rule_options": [option], "coverage": 0.9, "collateral": 0.0, "collateral_upper": 0.001}
    if network:
        data["network"] = network
    return {"rule": Rule.of(PROPOSED), "data": data, "decision": "alert_with_rule"}


def test_an_option_on_a_shared_network_asks_for_it_even_if_the_proposed_rule_does_not() -> None:
    p = proposal(ELSEWHERE, SHARED)
    assert choices.shared_network(p) is None
    found = choices.shared_network(p, Rule.of(OTHER))
    assert found is not None and (found["asn"], found["matched_pct"]) == (13335, 12.0)


def test_an_option_does_not_inherit_the_network_of_the_proposed_rule_when_it_has_its_own() -> None:
    p = proposal(SHARED, ELSEWHERE)
    assert choices.shared_network(p) is not None and choices.shared_network(p, Rule.of(OTHER)) is None


def test_the_brief_is_written_again_for_the_rule_and_the_effect_chosen() -> None:
    p = proposal(None, {})
    p["data"]["facts"] = {"action": "log"}
    p["brief"] = written_by_engine(p, "en")
    chosen = {"alternative": 1, "kind": "wider", "rule": OTHER, "coverage_pct": 95.0, "collateral_pct_max": 2.0,
              "past_traffic_matched_pct": 1.2, "action": "Captcha", "effect": "challenge"}  # fmt: skip
    after = brief_of({**p, "rule": Rule.of(OTHER), "data": {**p["data"], "choice": chosen}})
    assert "only records" in p["brief"]["impact"] and "only records" not in after["impact"]
    assert "challenge" in after["impact"] and "2" in after["impact"]
    assert (after["verdict"], after["confidence"]) == (p["brief"]["verdict"], p["brief"]["confidence"])
