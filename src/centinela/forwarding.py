"""Copy of the audit log to a SIEM, over syslog or a signed webhook, according to ``[audit]``.

It goes in order and with a cursor in the database: what cannot be delivered is retried on the next
pass from where it stopped. The first time, everything stored is sent.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from centinela.errors import ExternalServiceError
from centinela.http import Network
from centinela.notifications import Remote
from centinela.store import Store

BATCH = 200
PRIORITY = 13 * 8 + 6  # facility "log audit", informational severity
_TABLES = ("admin_audit", "audit")


def _event(table: str, row: Mapping[str, Any]) -> dict[str, Any]:
    common = {"id": row["id"], "date": row["date"], "action": row["action"]}
    if table == "admin_audit":
        return {
            "type": "administration", **common, "user": row["user"], "object": row["object"],
            "detail": row["detail"], "hash": row["hash"],
        }  # fmt: skip
    return {
        "type": "decision", **common, "user": row["person"], "proposal": row["proposal"],
        "tenant": row["tenant"], "service": row["service"], "reason": row["reason"], "detail": row["detail"],
        "hash": row["hash"],
    }  # fmt: skip


def syslog_message(evento: Mapping[str, Any], host_machine: str) -> bytes:
    """RFC 5424, with the event as JSON in the message. JSON leaves no line breaks."""
    when = datetime.fromtimestamp(evento["date"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = json.dumps(dict(evento), ensure_ascii=False)
    return f"<{PRIORITY}>1 {when} {host_machine or '-'} centinela - audit - {text}".encode("utf-8", "replace")


class Forwarder:
    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        self.syslog = urlsplit(str(cfg["syslog"])) if cfg.get("syslog") else None
        self.webhook = None
        if cfg.get("webhook_env"):
            channel = {"type": "webhook", "url_env": cfg["webhook_env"], "signature_env": cfg.get("signature_env"),
                     "ca": cfg.get("ca"), "allow_http": cfg.get("allow_http")}  # fmt: skip
            self.webhook = Remote(channel, env, network)

    def _deliver(self, events: list[dict[str, Any]]) -> None:
        if self.syslog and self.syslog.hostname and self.syslog.port:
            destination, host_machine = (self.syslog.hostname, self.syslog.port), socket.gethostname()
            try:
                if self.syslog.scheme == "udp":
                    family, kind, proto, _, address = socket.getaddrinfo(*destination, type=socket.SOCK_DGRAM)[0]
                    with socket.socket(family, kind, proto) as s:
                        for e in events:
                            s.sendto(syslog_message(e, host_machine)[:8_000], address)
                else:
                    with socket.create_connection(destination, timeout=10) as s:
                        for e in events:
                            m = syslog_message(e, host_machine)
                            s.sendall(f"{len(m)} ".encode() + m)  # RFC 6587: each message with its length
            except OSError as e:
                raise ExternalServiceError(f"cannot send the audit log over syslog: {e}") from e
        if self.webhook:
            self.webhook.publish({"events": events})

    def send(self, db: Store) -> int:
        """Delivers what is new. Returns how many events went out."""
        total = 0
        for table in _TABLES:
            key = f"forwarded_{table}"
            while rows := db.unforwarded(table, int(db.setting(key) or 0), BATCH):
                self._deliver([_event(table, f) for f in rows])
                db.set_setting(key, str(rows[-1]["id"]))
                total += len(rows)
                if len(rows) < BATCH:
                    break
        return total
