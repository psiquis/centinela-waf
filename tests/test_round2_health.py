"""Finding 28 of the review of 0.6.0: what is stored are codes, not English sentences."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from centinela.engine import analyze
from centinela.errors import CentinelaError, public_message
from centinela.i18n import server_text
from centinela.messages import item, msg
from centinela.model import Normalizer, WindowBuilder
from centinela.simulator import PATHS, SENSITIVE, window
from centinela.store import Store


def test_28_a_failed_channel_is_stored_as_code_and_parameters(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    db.record_notification_failure("acme", "tenant:teams:x", msg("response_too_large", host="h.example"))
    db.record_notification_failure("acme", "tenant:slack:x", "TimeoutError")
    by_channel = {f["channel"]: f for f in db.notification_failures("acme")}
    stored = by_channel["tenant:teams:x"]
    assert (stored["code"], stored["params"]) == ("response_too_large", {"host": "h.example"})
    assert stored["error"] == "response too large from h.example"
    assert by_channel["tenant:slack:x"]["error"] == "TimeoutError"


def test_28_a_message_inside_another_keeps_its_code() -> None:
    inner = msg("apply_not_possible", why=msg("no_rule_to_approve"))
    sent = json.loads(json.dumps(item(public_message(CentinelaError(inner)))))
    assert sent["params"]["why"]["code"] == "no_rule_to_approve"
    spanish = server_text("es", sent["code"], sent["params"], sent["message"])
    assert "esta alerta no tiene regla que aprobar" in spanish


def test_31_repeated_requests_of_a_window_share_a_row() -> None:
    builder = WindowBuilder(Normalizer(["/api/"], []))
    event = {"ip": "198.51.100.1", "asn": 64500, "method": "GET", "path": "/api/x", "status": 401, "ua": "curl/8"}
    for _ in range(1_000):
        builder.add_event(event)
    builder.add_event({**event, "ip": "198.51.100.2"})
    t = builder.traffic()
    assert len(builder.rows) == 2 and t.total == 1_001 and sorted(t.n.tolist()) == [1, 1_000]
    assert sorted(t.ip.tolist()) == ["198.51.100.1", "198.51.100.2"] and t.e4xx.sum() == 1_001


@pytest.mark.parametrize("scenario", ["scanner", "rotating_agent", "reset_abuse", "mimic"])
def test_31_the_decision_does_not_depend_on_how_rows_are_kept(base: Any, scenario: str) -> None:
    results = []
    for per_record in (True, False):
        builder = WindowBuilder(Normalizer([*PATHS, *SENSITIVE], ["MyShop/"]), per_record=per_record)
        for event in window(scenario, 5):
            builder.add_event(event)
        results.append(analyze(builder.traffic(), base, sensitive=SENSITIVE))
    one, shared = results
    assert (one.decision, one.rule, one.signals, one.measurements) == (
        shared.decision, shared.rule, shared.signals, shared.measurements,
    )  # fmt: skip
    assert (one.coverage, one.collateral_upper) == (shared.coverage, shared.collateral_upper)
