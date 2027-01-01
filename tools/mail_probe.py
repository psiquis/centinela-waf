"""Sends a real alert by mail from inside the container of OAW: simulated traffic with a scanner in it, analyzed by
the engine, and the alert that comes out delivered to the mail server given, with a template and a blind copy.

    docker compose --profile mail up -d mail
    docker compose run --rm -T --no-deps --entrypoint python oaw - mail you@example.com < tools/mail_probe.py

Arguments: host of the mail server, recipient, and optionally port (587) and sender (oaw@ the recipient's domain).
Nothing is read from the configuration of the installation and its database is not touched.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from oaw.cli import _load_at_once
from oaw.config import parse_config
from oaw.service import Core
from oaw.simulator import PATHS, SENSITIVE, week, window

END = 1_800_000_000 // 86_400 * 86_400 + 12 * 3_600


def main(host: str, to: str, port: str = "587", sender: str = "") -> None:
    email = {
        "type": "email", "host": host, "port": int(port), "tls": "none", "allow_plain": True,
        "from": sender or "oaw@" + to.rpartition("@")[2], "to": [to], "bcc": ["audit@" + to.rpartition("@")[2]],
        "from_name": "OAW probe", "subject": "{{title}}",
        "body": "Probe with simulated traffic.\n\n{{details}}\n\nAlert {{alert_id}} at {{date}}.",
    }  # fmt: skip
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "traffic.jsonl"
        history, attack = week(11, END, by_window=60), [(END, e) for e in window("scanner", 40)]

        def write(rows: list) -> None:
            log.write_text("\n".join(json.dumps({"time": t, **e}) for t, e in rows))

        service = {
            "waf": "cloudflare", "paths": PATHS, "sensitive_paths": SENSITIVE, "delay_minutes": 0,
            "source": {"type": "file", "path": str(log)}, "thresholds": {"min_volume_excess": 10_000_000},
        }  # fmt: skip
        write([*history, *attack])
        core = Core(
            parse_config({
                "database": f"{folder}/probe.db", "services": {"shop": service}, "notifications": [email],
                "network": {"allowed": [host]},
            }),
            {},
        )  # fmt: skip
        shop = core.cfg.services["shop"]
        _load_at_once(core, shop, END)
        write(attack)
        _, alert = core.process(shop, END)
        pending = core.notify_pending()
        core.db.close()
    if not alert or pending:
        raise SystemExit(f"alert: {alert}, notifications still pending: {pending}")
    print(f"alert {alert} handed to {host}:{port} for {to}")


if __name__ == "__main__":
    main(*sys.argv[1:5])
