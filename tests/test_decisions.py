"""Choosing when approving: one of the rules the engine measured, the action of the WAF, and the explicit
confirmation a shared egress network asks for. Written from the side of whoever wants a rule the engine did not
measure, an action the service does not allow, or an approval without the confirmation."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from oaw import choices
from oaw.cli import main
from oaw.errors import ForbiddenError, OAWError
from oaw.inventory import Inventory
from oaw.model import Rule
from oaw.service import Core
from oaw.store import APPROVED, PENDING
from tests.test_api_tokens import new_token, with_alert
from tests.test_server import DATA, SetupSession, soc  # noqa: F401  (the fixture)

JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
PROPOSED = {"asn": 64500}
ALTERNATIVES = [
    {"rule": PROPOSED, "coverage_pct": 91.0, "collateral_pct_max": 0.4, "past_traffic_matched_pct": 0.1, "kind": "proposed"},
    {"rule": {"asn": 64500, "path": "/login"}, "coverage_pct": 74.5, "collateral_pct_max": 0.05,
     "past_traffic_matched_pct": 0.0, "kind": "narrower"},
    {"rule": {"ja4": JA4}, "coverage_pct": 97.0, "collateral_pct_max": 2.5, "past_traffic_matched_pct": 1.2, "kind": "wider"},
]  # fmt: skip
RECOMMENDATION = {"level": "challenge", "reasons": ["new_fingerprint", "errors_on_sensitive_path"]}
SHARED = {"asn": 13335, "history_requests": 5000, "shared_egress": True, "matched_pct": 48.2, "sets_apart": []}


TARGET = {"account_id": "123456789012", "web_acl": "main", "scope": "REGIONAL", "region": "eu-west-1"}


def alert(m: SetupSession, signature: str = "x", rule: dict[str, Any] | None = None, **data: Any) -> str:
    """An alert on acme/web (AWS WAF, deployed by hand) with what the engine would have stored."""
    db = m.db()
    try:
        inv = Inventory(db)
        if not inv.services("acme"):
            inv.add_connection("acme", "s", "splunk", {"url": "https://s.example"})
            config = {"connection": "s", "waf": "aws", "source": {"query": "search x"}, "target": TARGET}
            inv.add_service("acme", "web", config)
        return db.create_proposal(
            "acme/web", int(time.time()) - 600, "alert_with_rule", signature, Rule.of(rule or PROPOSED),
            {**DATA, "coverage": 0.91, "collateral_upper": 0.004, "collateral": 0.001, **data}, tenant="acme",
        )  # fmt: skip
    finally:
        db.close()


def core_of(m: SetupSession) -> Core:
    db = m.db()
    cfg, env = m.soc.api.live_cfg.read(db)
    return Core(cfg, env, store=db)


def approve(nav: Any, pid: str, **more: Any) -> tuple[int, Any]:
    return nav.post(f"/api/proposals/{pid}/decide", {"action": "approve", "reason": "seen in the SIEM", **more})


# --- reading what was stored ---------------------------------------------------------


def test_an_alert_without_the_new_keys_has_one_option_and_no_recommendation() -> None:
    old = {"rule": Rule.of(PROPOSED), "data": {"coverage": 0.9, "collateral_upper": 0.001, "recommendation": "rate_limit",
           "alternatives": [{"conditions": {"asn": 1}, "reason": "low_coverage", "coverage": 0.1, "collateral_upper": 0}]}}  # fmt: skip
    (only,) = choices.options(old)
    assert (only.index, only.kind, only.coverage_pct, only.collateral_pct_max) == (0, "proposed", 90.0, 0.1)
    assert choices.recommendation(old["data"]) is None and choices.shared_network(old) is None
    assert choices.options({"rule": None, "data": {}}) == []


@pytest.mark.parametrize(
    "entry",
    [
        {"rule": {"asn": "64500"}, "kind": "wider"},  # a value that is not valid
        {"rule": {"path": '/a" or 1 eq 1'}, "kind": "narrower"},  # text that would end up in an expression
        {"rule": {"ip": "192.0.2.1"}, "kind": "narrower"},  # never by address
        {"rule": {"asn": 1}, "kind": "anything"},
        {"rule": PROPOSED, "kind": "wider"},  # the proposed rule again
        "asn=1",
        {"kind": "wider"},
    ],
)
def test_an_entry_that_is_not_a_valid_rule_is_not_an_option(entry: Any) -> None:
    p = {"rule": Rule.of(PROPOSED), "data": {"alternatives": [entry, ALTERNATIVES[1]]}}
    assert [(o.index, o.kind) for o in choices.options(p)] == [(0, "proposed"), (1, "narrower")]


def test_at_most_three_options_and_the_figures_of_each() -> None:
    more = [*ALTERNATIVES, {"rule": {"asn": 64500, "method": "POST"}, "kind": "narrower"}]
    listed = choices.options({"rule": Rule.of(PROPOSED), "data": {"alternatives": more, "coverage": 0.5}})
    assert [o.kind for o in listed] == ["proposed", "narrower", "wider"]
    assert listed[0].coverage_pct == 91.0 and listed[2].figures() == {
        "coverage_pct": 97.0, "collateral_pct_max": 2.5, "past_traffic_matched_pct": 1.2,
    }  # fmt: skip
    odd = {"level": "block", "reasons": ["ok_code", "Not a code", 7, "x" * 80]}
    assert choices.recommendation({"recommendation": odd}) == {"level": "block", "reasons": ["ok_code"]}
    assert choices.recommendation({"recommendation": {"level": "destroy", "reasons": []}}) is None


def test_which_rules_reach_a_shared_network() -> None:
    by_name = {"rule": Rule.of({"asn": 13335, "path": "/login"}), "data": {}}
    assert choices.shared_network(by_name) == {
        "asn": 13335,
        "name": "Cloudflare",
        "matched_pct": None,
        "history_requests": None,
    }
    by_fact = {"rule": Rule.of({"ja4": JA4}), "data": {"network": SHARED}}
    assert choices.shared_network(by_fact) == {
        "asn": 13335,
        "name": "Cloudflare",
        "matched_pct": 48.2,
        "history_requests": 5000,
    }
    # another of the measured rules: the share was measured for the proposed one only
    assert choices.shared_network(by_fact, Rule.of({"ja4": JA4, "path": "/login"}))["matched_pct"] is None
    cloud = {"rule": Rule.of({"asn": 16509}), "data": {"network": {"asn": 16509, "shared_egress": False}}}
    assert choices.shared_network(cloud) is None
    lying = {"rule": Rule.of({"asn": 64500}), "data": {"network": {"asn": 64500, "shared_egress": True}}}
    assert choices.shared_network(lying) is None  # only the networks of the table count


# --- the API ---------------------------------------------------------------------------


def test_the_alert_says_what_can_be_chosen(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES, recommendation=RECOMMENDATION)
    ana = soc.nav("ana")
    seen = ana.get(f"/api/proposals/{pid}")[1]["choices"]
    assert seen["open"] is True
    assert [(x["index"], x["kind"], x["selectable"]) for x in seen["alternatives"]] == [
        (0, "proposed", True), (1, "narrower", True), (2, "wider", True),
    ]  # fmt: skip
    assert seen["alternatives"][1]["rule"] == "asn = 64500 and path starts with /login"
    actions = {x["name"]: x for x in seen["actions"]}
    assert list(actions) == ["Count", "Challenge", "Captcha", "Block"] and actions["Count"]["default"]
    assert actions["Challenge"]["selectable"] and not actions["Block"]["selectable"]
    assert actions["Block"]["not_selectable_reason_code"] == "block_needs_permission"
    assert seen["recommendation"] == RECOMMENDATION and seen["recommended_action"] == "Challenge"
    assert seen["chosen"] == {
        "alternative": 0,
        "kind": "proposed",
        "action": "Count",
        "shared_network_confirmed": False,
    }
    assert seen["shared_network"] is None

    plain = ana.get(f"/api/proposals/{alert(soc, 'old')}")[1]
    assert [x["kind"] for x in plain["choices"]["alternatives"]] == ["proposed"]
    assert plain["choices"]["recommendation"] is None and plain["choices"]["recommended_action"] is None


def test_the_preview_is_the_rule_that_would_be_approved_and_changes_nothing(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES)
    ana = soc.nav("ana")
    before = ana.get(f"/api/proposals/{pid}")[1]
    status_code, seen = ana.get(f"/api/proposals/{pid}/preview?alternative=1&waf_action=Challenge")
    assert status_code == 200, seen
    body = json.loads(seen["rule"]["body"])
    assert seen["rule"]["action"] == "Challenge" == seen["deploy_to"]["action"] and "Challenge" in body["Action"]
    assert "/login" in seen["rule"]["body"] and "/login" not in before["rule"]["body"]
    assert (seen["coverage_pct"], seen["collateral_pct_max"]) == (74.5, 0.05)
    assert seen["chosen"] == {"alternative": 1, "kind": "narrower", "action": "Challenge"}
    assert seen["deploy_to"]["effect"]["code"] == "deploy_effect_challenge"
    after = ana.get(f"/api/proposals/{pid}")[1]
    assert after["rule"] == before["rule"] and after["history"] == before["history"] and "choice" not in after["data"]
    assert ana.get(f"/api/proposals/{pid}/preview")[1]["rule"]["body"] == before["rule"]["body"]
    for query, code in (
        ("alternative=3", "alternative_not_valid"), ("alternative=-1", "filter_number"),
        ("waf_action=Allow", "waf_action_not_offered"), ("waf_action=Block", "block_needs_permission"),
        ("waf_action=a%22b", "waf_action_not_valid"),
    ):  # fmt: skip
        status_code, r = ana.get(f"/api/proposals/{pid}/preview?{query}")
        assert (status_code, r["code"]) == (400, code), (query, r)


def test_the_choice_is_what_is_approved_audited_and_exported(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES)
    ana = soc.nav("ana")
    status_code, r = approve(ana, pid, alternative=1, waf_action="Challenge")
    assert (status_code, r["status"]) == (200, "approved"), r
    seen = ana.get(f"/api/proposals/{pid}")[1]
    assert seen["neutral_rule"] == "asn = 64500 and path starts with /login"
    assert seen["rule"]["action"] == "Challenge" and "/login" in seen["rule"]["body"]
    assert seen["deploy_to"]["action"] == "Challenge" and seen["coverage"] == pytest.approx(0.745)
    assert seen["collateral_upper"] == pytest.approx(0.0005)
    assert seen["choices"]["open"] is False
    assert seen["choices"]["chosen"] == {
        "alternative": 1, "kind": "narrower", "action": "Challenge", "shared_network_confirmed": False,
    }  # fmt: skip
    # the list still starts with what the engine proposed, with its own figures
    assert seen["choices"]["alternatives"][0]["rule"] == "asn = 64500"
    assert seen["choices"]["alternatives"][0]["coverage_pct"] == 91.0
    db = soc.db()
    try:
        stored = db.proposal(pid)
        approved = next(x for x in db.audit(pid) if x["action"] == APPROVED)
        raw = db.db.execute("SELECT rule FROM proposals WHERE id=?", (pid,)).fetchone()[0]
    finally:
        db.close()
    detail = json.loads(approved["detail"])
    assert detail["choice"] == {
        "alternative": 1, "kind": "narrower", "rule": {"asn": 64500, "path": "/login"}, "action": "Challenge",
    }  # fmt: skip
    assert detail["approved"]["action"] == "Challenge" and "/login" in detail["approved"]["expression"]
    # the column keeps what the engine proposed: it is what tells the attack from the baseline
    assert json.loads(raw) == PROPOSED and stored["proposed_rule"] == Rule.of(PROPOSED)
    assert str(stored["rule"]) == "asn = 64500 and path starts with /login"
    report = ana.raw("GET", "/api/report")[2]
    assert "asn = 64500 and path starts with /login" in report


def test_nothing_is_chosen_that_was_not_measured_or_is_not_allowed(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES)
    ana = soc.nav("ana")
    for more, status, code in (
        ({"alternative": 3}, 422, "alternative_not_valid"),
        ({"alternative": True}, 422, "alternative_not_valid"),
        ({"alternative": "1"}, 422, "alternative_not_valid"),
        ({"alternative": {"asn": 1}}, 422, "alternative_not_valid"),
        ({"waf_action": "Allow"}, 422, "waf_action_not_offered"),
        ({"waf_action": "Block"}, 422, "block_needs_permission"),
        ({"waf_action": 'Count"} or {"'}, 422, "waf_action_not_valid"),
        ({"waf_action": 3}, 422, "field_expects_text"),
        ({"confirm_shared_network": "yes"}, 422, "field_expects_boolean"),
        ({"rule": {"asn": 1}}, 422, None),
    ):  # fmt: skip
        status_code, r = approve(ana, pid, **more)
        assert status_code == status and (code is None or r["code"] == code), (more, r)
    assert ana.get(f"/api/proposals/{pid}")[1]["status"] == "pending"
    # an alert with nothing stored has only its own rule
    assert approve(ana, alert(soc, "old"), alternative=1)[1]["code"] == "alternative_not_valid"
    # and a choice belongs to the approval: not to a closing, not to what is already approved
    r = ana.post(f"/api/proposals/{pid}/decide", {"action": "legitimate", "reason": "a partner", "alternative": 1})[1]
    assert r["code"] == "choice_only_pending"
    assert approve(ana, pid)[0] == 200
    r = ana.post(f"/api/proposals/{pid}/decide", {"action": "mark_applied", "waf_action": "Challenge"})[1]
    assert r["code"] == "choice_only_pending"


def test_a_token_lowers_what_is_proposed_and_never_raises_it(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES)
    token = new_token(soc, "ana", "decide")[0]
    for more in ({"alternative": 2}, {"waf_action": "Challenge"}, {"alternative": 1, "waf_action": "Captcha"}):
        status_code, r = approve(token, pid, **more)
        assert (status_code, r["code"]) == (403, "token_cannot_raise_impact"), (more, r)
    seen = token.get(f"/api/proposals/{pid}")[1]["choices"]
    assert [x["selectable"] for x in seen["alternatives"]] == [True, True, False]
    assert [x["selectable"] for x in seen["actions"]] == [True, False, False, False]
    assert token.get(f"/api/proposals/{pid}/preview?waf_action=Challenge")[0] == 403
    status_code, r = approve(token, pid, alternative=1, waf_action="Count")
    assert (status_code, r["status"]) == (200, "approved")
    assert token.get(f"/api/proposals/{pid}")[1]["neutral_rule"].endswith("/login")


# --- a shared egress network -----------------------------------------------------------


def test_a_shared_network_is_approved_only_with_its_confirmation(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, rule={"asn": 13335, "path": "/login"}, network=SHARED)
    ana = soc.nav("ana")
    seen = ana.get(f"/api/proposals/{pid}")[1]["choices"]["shared_network"]
    assert seen == {
        "asn": 13335,
        "name": "Cloudflare",
        "matched_pct": 48.2,
        "history_requests": 5000,
        "confirmation_required": True,
    }
    status_code, r = approve(ana, pid)
    assert (status_code, r["code"]) == (422, "shared_network_unconfirmed"), r
    assert r["params"] == {"asn": 13335, "name": "Cloudflare", "pct": 48.2}
    assert approve(ana, pid, confirm_shared_network=False)[1]["code"] == "shared_network_unconfirmed"
    assert ana.get(f"/api/proposals/{pid}")[1]["status"] == "pending"
    # a token is not the person who confirms, whatever it sends
    token = new_token(soc, "ana", "decide")[0]
    status_code, r = approve(token, pid, confirm_shared_network=True)
    assert (status_code, r["code"]) == (403, "token_cannot_confirm_shared"), r
    assert approve(ana, pid, confirm_shared_network=True)[0] == 200
    after = ana.get(f"/api/proposals/{pid}")[1]
    assert after["choices"]["chosen"]["shared_network_confirmed"] is True
    assert after["choices"]["shared_network"]["confirmation_required"] is False
    db = soc.db()
    try:
        approved = next(x for x in db.audit(pid) if x["action"] == APPROVED)
    finally:
        db.close()
    assert json.loads(approved["detail"])["choice"] == {"shared_network": 13335}
    assert json.loads(approved["detail"])["approved"]["shared_network"] == 13335

    # the network behind the traffic, not named in the rule, and a share nobody measured
    unknown = alert(soc, "y", rule={"ja4": JA4}, network={"asn": 36183, "shared_egress": True, "history_requests": 0})
    r = approve(ana, unknown)[1]
    assert r["code"] == "shared_network_unconfirmed_unknown" and r["params"]["asn"] == 36183
    # any other network asks for nothing
    assert (
        approve(ana, alert(soc, "z", network={"asn": 64500, "shared_egress": False, "history_requests": 9}))[0] == 200
    )


def test_the_confirmation_is_asked_for_on_every_path(soc: SetupSession, capsys: Any) -> None:  # noqa: F811
    pid = alert(soc, rule={"asn": 13335})
    args = ["--config", str(soc.folder / "oaw.toml"), "approve", pid, "--person", "ana", "--reason", "seen"]
    assert main(args) != 0 and "shared by unrelated people" in capsys.readouterr().err
    assert main([*args, "--confirm-shared-network"]) == 0
    db = soc.db()
    try:
        assert db.proposal(pid)["status"] == APPROVED
        assert db.proposal(pid)["data"]["choice"] == {"shared_network": 13335}
    finally:
        db.close()


def test_an_approval_from_before_the_confirmation_is_not_good_to_create_the_rule(soc: SetupSession) -> None:  # noqa: F811
    """Approved by a version that did not ask: what is stored lacks the confirmation, so creating it asks again."""
    pid = alert(soc, rule={"asn": 13335})
    db = soc.db()
    try:
        db.review(pid, APPROVED, "ana", "before", int(time.time()) + 3600, approval={"waf": "aws", "action": "Count"})
        p = db.proposal(pid)
    finally:
        db.close()
    assert "shared_network" not in json.loads(p["approval"])
    core = core_of(soc)
    try:
        assert core.approval_of(p)["shared_network"] == 13335
    finally:
        core.db.close()


def test_an_invalidated_approval_forgets_the_choice(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES)
    assert approve(soc.nav("ana"), pid, alternative=2, waf_action="Captcha")[0] == 200
    db = soc.db()
    try:
        assert db.proposal(pid)["data"]["coverage"] == pytest.approx(0.97)
        assert db.invalidate(pid, "oaw", "changed")
        p = db.proposal(pid)
    finally:
        db.close()
    assert p["status"] == PENDING and "choice" not in p["data"] and "proposed_rule" not in p
    assert p["rule"] == Rule.of(PROPOSED) and p["data"]["coverage"] == pytest.approx(0.91)
    assert p["data"]["collateral_upper"] == pytest.approx(0.004)


# --- what was decided before -----------------------------------------------------------


def test_similar_alerts_of_the_same_client_and_how_they_ended(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    first = alert(soc, "same")
    ana.post(f"/api/proposals/{first}/decide", {"action": "legitimate", "reason": "the partner crawler"})
    second = alert(soc, "other", rule={"ja4": JA4})
    approve(ana, second)
    unrelated = alert(soc, "else", rule={"path": "/x"})
    approve(ana, unrelated)
    theirs = with_alert(soc, tenant="globex2", signature="same")  # another client, the same signature
    db = soc.db()
    try:
        db.review(theirs, "rejected", "admin", "not ours to see")
        waiting = db.create_proposal(
            "acme/web", int(time.time()), "alert_with_rule", "same", Rule.of(PROPOSED), dict(DATA), tenant="acme"
        )
        db.db.commit()
    finally:
        db.close()
    now = alert(soc, "same", rule={"ja4": JA4, "path": "/login"})
    similar = ana.get(f"/api/proposals/{now}")[1]["similar"]
    assert [(x["id"], x["similarity"], x["status"]) for x in similar] == [
(first, "same_pattern", "legitimate"), (second, "same_rule", "approved"),
    ]  # fmt: skip
    assert similar[0]["decision"]["action"] == "legitimate" and similar[0]["decision"]["user"] == "ana"
    assert similar[0]["decision"]["reason"] == "the partner crawler" and similar[0]["in_waf"] is False
    assert waiting not in {x["id"] for x in similar} and theirs not in {x["id"] for x in similar}
    assert "not ours to see" not in json.dumps(similar)
    assert ana.get(f"/api/proposals/{unrelated}")[1]["similar"] == []


def test_a_wrong_choice_from_the_core_changes_nothing(soc: SetupSession) -> None:  # noqa: F811
    pid = alert(soc, alternatives=ALTERNATIVES)
    core = core_of(soc)
    try:
        with pytest.raises(OAWError):
            core.approve(pid, "ana", "x", alternative=5)
        with pytest.raises(ForbiddenError):
            core.approve(pid, "ana", "x", alternative=2, token=True)
        assert core.db.proposal(pid)["status"] == PENDING and core.db.audit(pid) == []
    finally:
        core.db.close()
