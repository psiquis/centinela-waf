"""Finding 28 of the review of 0.6.0: what is stored are codes, not English sentences."""

from __future__ import annotations

import json
from pathlib import Path

from centinela.errors import CentinelaError, public_message
from centinela.i18n import server_text
from centinela.messages import item, msg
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
