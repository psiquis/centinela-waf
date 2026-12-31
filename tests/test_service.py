from __future__ import annotations

import argparse
import json
import re
import shlex
import tomllib
from pathlib import Path
from typing import Any

import pytest

from oaw import engine
from oaw.cli import _load_at_once, main
from oaw.config import parse_config
from oaw.errors import ConfigError, OAWError, SourceError
from oaw.model import Rule, Traffic
from oaw.service import Core
from oaw.simulator import PATHS, SENSITIVE, window
from oaw.store import APPROVED, REJECTED, Store
from tests.conftest import END


def conf(d: Path, **more: Any) -> dict[str, Any]:
    # the simulated window carries far more volume than the simulated week: the volume alert is not tested here
    service = {"waf": "cloudflare", "paths": PATHS, "sensitive_paths": SENSITIVE, "delay_minutes": 0,
                "source": {"type": "file", "path": str(d / "t.jsonl")},
                "thresholds": {"min_volume_excess": 10_000_000}, **more.pop("service", {})}  # fmt: skip
    return {"database": str(d / "c.db"), "services": {"shop": service}, **more}


def write(d: Path, *blocks: tuple[int, list[dict[str, Any]]], base: Any = ()) -> None:
    rows = [*base, *((t, e) for t, evs in blocks for e in evs)]
    (d / "t.jsonl").write_text("\n".join(json.dumps({"time": t, **e}) for t, e in rows))


@pytest.fixture
def prepare(tmp_path: Path, history_data: Any) -> Any:
    def apply_change(*blocks: tuple[int, list[dict[str, Any]]], env: Any = None, **more: Any) -> Core:
        write(tmp_path, *blocks, base=history_data)
        c = Core(parse_config(conf(tmp_path, **more)), env or {})
        _load_at_once(c, c.cfg.services["shop"], END)
        write(tmp_path, *blocks)
        return c

    return apply_change


def steps(c: Core, n: int) -> list[tuple[str, str | None]]:
    return [c.process(c.cfg.services["shop"], END + 600 * i) for i in range(n)]


def test_long_attack_notifies_once(prepare: Any) -> None:
    c = prepare(*((END + 600 * i, window("scanner", 40 + i)) for i in range(4)))
    r = steps(c, 4)
    assert r[0][0] == engine.ALERT_WITH_RULE and r[0][1]
    assert all(pid is None for _, pid in r[1:])
    assert c.db.proposal(r[0][1])["times"] == 4


def test_second_simultaneous_attack_is_not_hidden(prepare: Any) -> None:
    c = prepare((END, window("scanner", 40)), (END + 600, window("scanner", 41) + window("rotating_agent", 41)))
    a, b = steps(c, 2)
    assert b[0] == engine.ALERT_WITH_RULE and b[1] and b[1] != a[1]


def test_rejecting_returns_traffic_to_the_baseline(prepare: Any) -> None:
    c = prepare((END, window("scanner", 40)))
    ((_, pid),) = steps(c, 1)
    rule = c.db.proposal(pid)["rule"]
    before = c.db.baseline("shop", END + 600, 7)
    c.db.review(pid, REJECTED, "ana", "it is our scanner")
    after = c.db.baseline("shop", END + 600, 7)
    assert after.n[after.mask(rule)].sum() > before.n[before.mask(rule)].sum() + 400


def test_approve_expire_and_audit(prepare: Any, capsys: Any) -> None:
    c = prepare((END, window("scanner", 40)))
    ((_, pid),) = steps(c, 1)
    with pytest.raises(OAWError, match="reviewing"):
        c.db.review(pid, APPROVED, " ", "")
    c.db.review(pid, APPROVED, "ana", "public", END + 3600)
    with pytest.raises(OAWError, match="already"):
        c.db.review(pid, APPROVED, "luis", "once more")
    c.notify_pending()
    assert c.db.expire_approved(END) == [] and c.db.expire_approved(END + 3600) == [pid]
    capsys.readouterr()
    c.notify_pending()
    assert "expired" in capsys.readouterr().out
    assert [x["action"] for x in c.db.audit(pid)] == ["approved", "expired"]


def test_deployment_removes_the_rule(prepare: Any) -> None:
    c = prepare((END, window("scanner", 40)))
    c.db.open_deployment("shop", END, END + 600, "ana", "v9")
    ((dec, pid),) = steps(c, 1)
    p = c.db.proposal(pid)
    assert dec == engine.ALERT_WITHOUT_RULE and p["rule"] is None and "deployment" in p["data"]["reason"]
    with pytest.raises(OAWError, match="no rule"):
        c.db.review(pid, APPROVED, "ana", "")


def test_without_history_no_decision(tmp_path: Path) -> None:
    write(tmp_path, (END, window("scanner", 40)))
    c = Core(parse_config(conf(tmp_path)), {})
    assert steps(c, 1) == [(engine.INSUFFICIENT_BASELINE, None)]


def test_incomplete_window_is_not_saved(tmp_path: Path) -> None:
    write(tmp_path, (END, window("quiet", 1)))
    c = Core(parse_config(conf(tmp_path, service={"max_events": 1000})), {})
    with pytest.raises(SourceError, match="max_events"):
        steps(c, 1)
    assert c.db.last_window("shop") is None
    write(tmp_path, (END, [{"method": "GET"}] * 100))
    with pytest.raises(SourceError, match="without method"):
        steps(c, 1)


def test_pending(tmp_path: Path) -> None:
    c = Core(parse_config(conf(tmp_path, service={"delay_minutes": 5})), {})
    s = c.cfg.services["shop"]
    assert c.pending(s, END + 299) == [END - 1200]
    assert c.pending(s, END + 300) == [END - 600]
    with c.db.transaction():
        c.db.save_window("shop", END - 1800, Traffic.from_rows([]), "x")
    assert c.pending(s, END + 300) == [END - 1200, END - 600]
    assert len(c.pending(s, END + 30 * 86_400)) == 144
    assert len(c.pending(s, END + 300, days=1)) == 143


def test_database_stores_no_personal_data(prepare: Any, tmp_path: Path) -> None:
    steps(prepare((END, window("scanner", 40))), 1)
    raw = b"".join(f.read_bytes() for f in tmp_path.glob("c.db*"))
    assert b"Mozilla" not in raw and b"/s1" not in raw and b"/product/1" not in raw
    assert (tmp_path / "c.db").stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("kind", ["teams", "slack", "webhook"])
def test_remote_notifications_and_retry(prepare: Any, server: Any, kind: str) -> None:
    notifications = [{"type": kind, "url_env": "U", "signature_env": "F"}]
    c = prepare(
        (END, window("scanner", 40)), notifications=notifications, env={"U": server.url + "/gancho?t=1", "F": "k"}
    )
    steps(c, 1)
    server.responds = lambda _: (400, {})
    assert c.notify_pending() == 1 and len(c.db.unnotified()) == 1
    server.responds = lambda _: (200, b"ok")
    assert c.notify_pending() == 0 and not c.db.unnotified()
    p = server.requests[-1]
    assert p["path"] == "/gancho?t=1" and "cf.bot_management.ja4" in p["body"]
    assert p["headers"]["X-Oaw-Signature"].startswith("sha256=")


def test_reopen_and_version(tmp_path: Path) -> None:
    a = Store(tmp_path / "x.db")
    a.close()
    b = Store(tmp_path / "x.db")
    b.db.execute("PRAGMA user_version=99")
    b.close()
    with pytest.raises(OAWError, match="version"):
        Store(tmp_path / "x.db")


@pytest.mark.parametrize(("change", "text"), [
    ({"waf": "other"}, "waf"), ({"made_up": 1}, "unknown"), ({"paths": ["/"]}, "everything"), ({"paths": ['/"']}, "paths"),
    ({"waf": "azure_fd", "conditions": ["path"]}, "azure_fd"), ({"thresholds": {"max_collateral": 0.5}}, "max_collateral"),
    ({"window_minutes": 7}, "parts"), ({"exceptions": [{"ip": "1"}]}, "unknown"),
    ({"exceptions": [{"asn": "x"}]}, "invalid condition"),
])  # fmt: skip
def test_invalid_config(tmp_path: Path, change: dict[str, Any], text: str) -> None:
    with pytest.raises(ConfigError, match=text):
        parse_config(conf(tmp_path, service=change))


def test_example_configuration() -> None:

    root = Path(__file__).parent.parent
    c = parse_config(tomllib.loads((root / "examples/oaw.toml").read_text()))
    assert Rule.of({"asn": 64496}) in c.services["shop"].exceptions


def test_cli(tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    import time

    now = 1_800_000_000 // 600 * 600
    monkeypatch.setattr(time, "time", lambda: now + 1.0)  # without depending on the real clock
    write(tmp_path, (now - 600, window("quiet", 1)))
    toml = tmp_path / "c.toml"
    toml.write_text(
        f'database = "{tmp_path}/c.db"\n[services.shop]\nwaf = "aws"\ndelay_minutes = 0\n'
        f'[services.shop.source]\ntype = "file"\npath = "{tmp_path}/t.jsonl"\n'
    )
    x = ["-c", str(toml)]
    assert main([*x, "check"]) == 0 and "requests" in capsys.readouterr().out
    assert main([*x, "health"]) == 1
    assert main([*x, "run"]) == 0 and main([*x, "health"]) == 0
    assert main([*x, "paths", "--service", "shop"]) == 0 and "/product" in capsys.readouterr().out
    assert main([*x, "deployment", "--service", "shop", "--person", "a", "--reason", "v2"]) == 0
    assert main([*x, "report"]) == 0 and main([*x, "proposals"]) == 0
    assert main([*x, "show", "nothing"]) == 2 and "does not exist" in capsys.readouterr().err
    assert main(["-c", "/no/existe", "health"]) == 2


def test_demo(capsys: Any) -> None:
    assert main(["demo", "--waf", "f5_xc"]) == 0
    out = capsys.readouterr().out
    assert '"action": "NEXT_POLICY"' in out and "Domain: shop.example.com" in out
    # its database is temporary: it must not suggest a command on an alert that no longer exists
    assert "To decide:" not in out and 'oaw approve ID --person NAME --reason "WHY"' in out
    assert "oaw server --demo" in out


def test_demo_shows_the_deployment_target_filled_in(capsys: Any) -> None:
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "Zone name: shop.example.com" in out and "Not filled in" not in out


def test_the_hint_of_a_notification_is_a_command_that_parses() -> None:
    from oaw.cli import _parser
    from oaw.i18n import text

    hint = text("en", "decide_cli", id="0a1b2c3d")
    assert hint == text("es", "decide_cli", id="0a1b2c3d")
    command = hint.removeprefix("To decide: ").split(", or ")[0]
    a = _parser().parse_args(shlex.split(command)[1:])
    assert (a.command, a.id, a.person, a.reason) == ("approve", "0a1b2c3d", "NAME", "WHY")
    assert _parser().parse_args(["legitimate", "0a1b2c3d", "--person", "NAME", "--reason", "WHY"]).id == "0a1b2c3d"


def test_every_option_of_the_command_line_has_help() -> None:
    from oaw.cli import _parser

    def walk(parser: argparse.ArgumentParser, name: str) -> list[str]:
        missing = []
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for sub_name, sub in action.choices.items():
                    missing += walk(sub, f"{name} {sub_name}")
            elif not action.help:
                missing.append(f"{name} {action.dest}")
        return missing

    assert walk(_parser(), "oaw") == []


def test_soc_mode_example() -> None:
    path = Path(__file__).parent.parent / "examples/soc.toml"
    text = path.read_text()
    assert parse_config(tomllib.loads(text)).soc
    # the commented blocks must also be valid once uncommented
    active = "\n".join(x[2:] if re.match(r"# (\[|\w+ = )", x) else x for x in text.splitlines())
    cfg = parse_config(tomllib.loads(active))
    assert cfg.llm and cfg.notifications and cfg.cloudflare["allow_apply"] and cfg.retention_days == 400


def test_proposals_json_matches_text_fields(tmp_path: Path, capsys: Any) -> None:
    from oaw.model import Rule
    from oaw.store import APPROVED, PENDING, Store

    posix = tmp_path.as_posix()
    toml = tmp_path / "c.toml"
    toml.write_text(
        f'database = "{posix}/c.db"\n[services.shop]\nwaf = "aws"\ndelay_minutes = 0\n'
        f'[services.shop.source]\ntype = "file"\npath = "{posix}/t.jsonl"\n'
    )
    db = Store(tmp_path / "c.db")
    rule = Rule.of({"asn": 64496})
    with_rule = db.create_proposal("shop", 1_800_000_000, "scanner", "sig-a", rule, {"times": 3})
    no_rule = db.create_proposal("shop", 1_800_000_600, "scanner", "sig-b", None, {"times": 2, "reason": "quiet"})
    db.review(with_rule, APPROVED, "ana", "ok")
    db.close()

    x = ["-c", str(toml)]
    assert main([*x, "proposals", "--json"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == 2
    assert all(set(row) == {"id", "window_start", "service", "status", "times", "rule", "reason"} for row in rows)
    by_id = {row["id"]: row for row in rows}
    assert by_id[with_rule]["rule"] == rule.as_dict() and by_id[with_rule]["reason"] is None
    assert by_id[no_rule]["rule"] is None and by_id[no_rule]["reason"] == "quiet"
    assert by_id[with_rule]["status"] == APPROVED and by_id[no_rule]["status"] == PENDING

    assert main([*x, "proposals", "--json", "--status", "pending", "--service", "shop"]) == 0
    assert [json.loads(line)["id"] for line in capsys.readouterr().out.splitlines()] == [no_rule]
    assert main([*x, "proposals", "--json", "--service", "other"]) == 0
    assert capsys.readouterr().out == ""
    assert main([*x, "proposals"]) == 0
    text = capsys.readouterr().out
    assert with_rule in text and no_rule in text and "no rule: quiet" in text
