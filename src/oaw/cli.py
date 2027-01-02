"""Command line."""

from __future__ import annotations

import argparse
import http.client
import json
import logging
import os
import signal
import sqlite3
import sys
import tempfile
import termios
import threading
import time
import tomllib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from oaw import __version__, choices, feeds
from oaw.auth import PROFILE_ROLES, ROLES, Auth, Profile, User
from oaw.brief import brief_of, engine_brief, summary
from oaw.config import Config, Service, load, parse_config, read_secrets
from oaw.errors import ConfigError, NotFoundError, OAWError
from oaw.i18n import LANGUAGES
from oaw.inventory import Inventory, soc_config
from oaw.messages import msg
from oaw.review import panel_of
from oaw.secrets_cleanup import prune_secrets, purge_tenant
from oaw.service import Core
from oaw.store import STATUSES, Store
from oaw.waf import CONDITIONS

log = logging.getLogger("oaw")
PRODUCT = "Open Autonomous WAF"


class _JsonFormatter(logging.Formatter):
    def format(self, r: logging.LogRecord) -> str:
        d = {
            "date": datetime.fromtimestamp(r.created, UTC).isoformat(),
            "level": r.levelname,
            "message": r.getMessage(),
        }
        if r.exc_info:
            d["error"] = self.formatException(r.exc_info)
        return json.dumps(d, ensure_ascii=False)


def _date(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _services(cfg: Config, name: str | None) -> list[Service]:
    if name is None:
        return list(cfg.services.values())
    if name not in cfg.services:
        raise ConfigError(f"service {name} does not exist")
    return [cfg.services[name]]


def _check_service(c: Core, s: Service, now: int) -> None:
    v = c.read_window(s, s.cutoff(now) - s.window_minutes * 60)
    missing_ones = [f"{x['field']} ({x['percentage']:.0f}%)" for x in c.missing_fields(s, v)]
    if missing_ones:
        print(f"{s.name}: fields missing from the records: {', '.join(missing_ones)}.")
    if not v.valid_count:
        raise OAWError("the query works, but the last window has no records")
    print(f"{s.name}: {v.valid_count} requests, {v.invalid} unreadable, "
          f"{100 * v.without_ja4 / v.valid_count:.0f}% without JA4, {100 * v.without_asn / v.valid_count:.0f}% without ASN. "
          f"Destination: {s.waf} ({', '.join(s.allowed_conditions)}).")  # fmt: skip


def _check_llm(c: Core) -> None:
    """Asks every agent about a made-up alert."""
    if not c.panel:
        return
    data = {
        "shifts": [{"field": "asn", "value": 64505, "before": 0.001, "now": 0.3}],
        "signals": {"probing": True, "errors": True}, "reason_code": "no_safe_combination",
        "measurements": {"requests": 900, "clients": 2, "pct_4xx": 85.0, "pct_probing": 80.0, "share_pct": 30.0},
        "facts": {"window_minutes": 10, "history_days": 7},
    }  # fmt: skip
    facts, _ = summary(data)
    brief, panel = c.panel.run(facts, data, engine_brief(facts, data, "alert_without_rule", "en"), "en")
    for x in panel_lines(panel):
        print(x)
    silent = [x for x in (*panel["reviewers"], panel["writer"]) if x and x["error"]]
    if silent:
        raise OAWError(f"{len(silent)} of the agents did not answer")
    print(f"Brief: {brief['headline']}")


def _check(c: Core, a: argparse.Namespace) -> int:
    """Tries everything even if something fails, to see at once what has to be fixed."""
    now, bad = int(time.time()), len(c.cfg.errors)
    tests = [(s.name, partial(_check_service, c, s, now)) for s in c.cfg.services.values()]
    for name, test_run in [*tests, ("LLM", partial(_check_llm, c))]:
        try:
            test_run()
        except OAWError as e:
            bad += 1
            print(f"{name}: FAIL, {e}")
        except Exception as e:  # without the message: it may carry a secret inside
            bad += 1
            print(f"{name}: FAIL, unexpected failure ({type(e).__name__})")
    for name, error in c.cfg.errors.items():
        print(f"{name}: FAIL, {error}")
    if bad:
        return 1
    print("All set.")
    return 0


def _fill(c: Core) -> int:
    """After a long stop, the gap is loaded as history before anything is analyzed. Returns the failures."""
    failures = 0
    for s in c.cfg.services.values():
        try:
            c.fill_gap(s, int(time.time()))
        except OAWError as e:
            failures += 1
            log.error("%s: could not fill the history gap: %s", s.name, e)
    return failures


def _run(c: Core, a: argparse.Namespace) -> int:
    c.workers = c.cfg.workers
    try:
        return _passes(c, a)
    finally:
        c.shutdown_workers()


def _passes(c: Core, a: argparse.Namespace) -> int:
    if not a.loop:
        still_in_waf = c.enforce_terms()  # before the gap of a long stop, which may take as long as the SIEM likes
        failures = _fill(c)
        return 1 if c.cycle(still_in_waf=still_in_waf) or failures or c.cfg.errors else 0
    halt = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: halt.set())
    log.info("running with %d services", len(c.cfg.services))
    c.should_stop = halt.is_set
    written = [float("-inf")]

    def beat() -> None:
        """What ``oaw health --live`` reads from another process. The cycle calls it every second while it waits."""
        if time.monotonic() - written[0] >= 30:
            written[0] = time.monotonic()
            c.db.beat()

    beat()
    c.enforce_terms()  # before the gap of a long stop: a rule past its term does not wait for the SIEM
    _fill(c)
    while not halt.is_set():
        try:
            if c.cfg.soc:
                _reload(c, a)
            beat()
            feeds.refresh_due(c.db, c.cfg.network, heartbeat=beat)
            c.cycle(heartbeat=beat)
        except Exception:  # the loop survives, and "health --live" warns if it stops advancing
            log.exception("failed cycle")
        halt.wait(60)
    log.info("orderly shutdown")
    return 0


def _reload(c: Core, a: argparse.Namespace) -> None:
    """Picks up additions, removals and new secrets without restarting."""
    cfg, env = soc_config(a.base, c.db), read_secrets(a.config)
    if cfg != c.cfg or env != c.env:
        c.reload(cfg, env)


LIVE_WITHIN = 900  # seconds without a heartbeat after which the process that watches counts as stopped


def _asked(url: str) -> tuple[bool, str]:
    """Whether the server at ``url`` answers its health and says its watcher is advancing. Straight to it,
    without the proxy of the environment: it is this machine or the one next to it."""
    x = urlsplit(url)
    if x.scheme not in ("http", "https") or not x.hostname:
        raise ConfigError("--url: give http://HOST:PORT of the server")
    connect = http.client.HTTPSConnection if x.scheme == "https" else http.client.HTTPConnection
    c = connect(x.hostname, x.port, timeout=5)
    try:
        c.request("GET", "/api/health")
        r = c.getresponse()
        r.read()
    except (OSError, http.client.HTTPException) as e:
        return False, f"the server does not answer ({type(e).__name__})"
    finally:
        c.close()
    return r.status == 200, f"the server answers {r.status}"


def _live(db: Store, a: argparse.Namespace) -> int:
    """Liveness and nothing else: the process is up and advancing. It says nothing about services that are
    behind or failing: that is the plain ``oaw health``, and the difference matters to whatever restarts
    containers, which must not kill a server because a SIEM is slow or a client is loading its history."""
    if a.url:
        ok, text = _asked(a.url)
    else:
        last = db.last_beat()
        age = None if last is None else int(time.time()) - last
        ok = age is not None and age < LIVE_WITHIN
        text = "no process has watched this database yet" if age is None else f"last sign of progress {age} s ago"
    print(f"{'alive' if ok else 'NOT ALIVE'}: {text}")
    return 0 if ok else 1


def _unknown_rules(c: Core, a: argparse.Namespace) -> int:
    found = c.unknown_rules()
    if not a.remove:
        for x in found:
            print(f"{x['id']}  {x['waf']}  zone {x['zone']}  found {_date(x['since'])}  {x['description']}")
        if not found:
            print("The last check found no rule in a WAF that this database does not know.")
        else:
            print("They were left in place. To remove one: oaw unknown-rules --remove ID --person NAME --yes")
        return 0
    if not a.person:
        raise ConfigError("--remove needs --person")
    if c.cfg.soc and not Auth(c.db).user(a.person).can("administer"):
        raise ConfigError(f"{a.person} is not an administrator")
    if not a.yes:
        print(f"Would remove from the WAF: {', '.join(a.remove)}. Nothing done: repeat with --yes.", file=sys.stderr)
        return 1
    for pid in a.remove:
        c.remove_unknown_rule(pid, a.person)
        print(f"{pid}: removed from the WAF")
    return 0


def _health(c: Core, a: argparse.Namespace) -> int:
    now, bad = int(time.time()), 0
    for s in c.cfg.services.values():
        last = c.db.last_window(s.name)
        limit = (3 * s.window_minutes + s.delay_minutes) * 60
        lag = None if last is None else now - last - s.window_minutes * 60
        ok = lag is not None and lag <= limit
        bad += not ok
        text = "no processed windows" if lag is None else f"{lag // 60} min behind"
        print(f"{s.name}: {'ok' if ok else 'BAD'}, {text}")
    for name, error in c.cfg.errors.items():
        print(f"{name}: FAIL, {error}")
    if unknown := c.unknown_rules():
        print(f"WARNING: {len(unknown)} rules in a WAF that this database does not know: oaw unknown-rules")
    return 1 if bad or c.cfg.errors else 0


def _proposals(c: Core, a: argparse.Namespace) -> int:
    entries = c.db.proposals(a.service, a.status)
    if a.json:
        for p in entries:
            row = {
                "id": p["id"],
                "window_start": _date(p["window_start"]),
                "service": p["service"],
                "status": p["status"],
                "times": p["times"],
                "rule": p["rule"].as_dict() if p["rule"] else None,
                "reason": p["data"].get("reason"),
            }
            print(json.dumps(row, ensure_ascii=False))
        return 0
    for p in entries:
        print(f"{p['id']}  {_date(p['window_start'])}  {p['service']}  {p['status']}  x{p['times']}  "
              f"{p['rule'] or 'no rule: ' + p['data']['reason']}")  # fmt: skip
    if not entries:
        print("There are no proposals.")
    return 0


def _client_name(c: Core, tenant: str) -> str:
    return str(Inventory(c.db).tenant(tenant)["name"]) if c.cfg.soc else ""


def brief_lines(brief: Mapping[str, Any]) -> list[str]:
    """The part of the brief that the notification above it does not carry."""
    source = brief["source"]
    by = f"written by {source['model']}" if source["kind"] == "model" else {
        "engine": "generated from the figures (no model)", "legacy": "from an earlier version"}[source["kind"]]  # fmt: skip
    if source["kind"] == "model" and brief["grounded"]:
        by += f", figures checked against the data, {brief['sentences_removed']} sentences removed"
    out = ["", f"Brief: {brief['verdict']}, {brief['confidence']} confidence ({by})"]
    out += [f"  {'+' if x['side'] == 'for' else '-'} [{x['weight']}] {x['point']}" for x in brief["evidence"]]
    out += [f"  ? [{x['likelihood']}] {x['hypothesis']} {x['assessment']}" for x in brief["innocent_explanations"]]
    out += [f"  [ ] {x}" for x in brief["before_approving"]]
    return [*out, f"  {brief['if_ignored']}"] if brief["if_ignored"] else out


def panel_lines(panel: Mapping[str, Any] | None) -> list[str]:
    """One line per reviewer."""
    if not panel:
        return []
    out = [f"Panel: {'; '.join(x['message'] for x in panel['derivation'])}"]
    out += [f"  {x['message']}" for x in panel["advice"]]
    for r in panel["reviewers"]:
        what = (
            f"{r['verdict']}, {r['confidence']}" if r["state"] == "answered" else f"abstained, {r['error']['message']}"
        )
        rule = f", rule ok: {r['rule_ok']}" if r["rule_ok"] in ("yes", "no") else ""
        out.append(f"  {r['role']} ({r['model']}, {r['latency_ms'] / 1_000:.1f} s): {what}{rule}")
        out += [f"      {x}" for x in r["reasons"][:1]]
    if writer := panel["writer"]:
        ending = "" if writer["state"] == "answered" else f": {writer['error']['message']}"
        out.append(f"  writer ({writer['model']}, {writer['latency_ms'] / 1_000:.1f} s){ending}")
    return out


def _show(c: Core, a: argparse.Namespace) -> int:
    p = c.db.proposal(a.id)
    rule = c.compile_rule(p, a.waf)
    if a.rule_only:
        if not rule:
            raise OAWError("this alert has no rule")
        print(rule.body)
        return 0
    from oaw.notifications import ConsoleChannel

    ConsoleChannel().send(
        {**p, "deploy_to": c.deploy_to(p, _client_name(c, p["tenant"]), a.waf), "language": c.language_of(p["tenant"])},
        rule,
    )
    print("\n".join([*brief_lines(brief_of(p, c.language_of(p["tenant"]))), *panel_lines(panel_of(p))]))
    for x in c.db.audit(a.id):
        print(f"{_date(x['date'])}  {x['person']}: {x['action']}. {x['reason']}")
    return 0


def _signer(c: Core, person: str, tenant: str) -> None:
    """In SOC mode the audit log carries real users, not free text."""
    if c.cfg.soc and not Auth(c.db).user(person).can("decide", tenant):
        raise ConfigError(f"{person} cannot decide on {tenant}")


def _review(action: str, done: str) -> Any:
    def apply_change(c: Core, a: argparse.Namespace) -> int:
        if c.cfg.soc:
            _signer(c, a.person, c.db.proposal(a.id)["tenant"])
        real_action = "apply" if action == "approve" and a.apply else action
        ticket = getattr(a, "ticket", "")
        expires = c.resolve(
            a.id, real_action, a.person, a.reason, getattr(a, "hours", None), ticket=ticket,
            alternative=getattr(a, "alternative", None), waf_action=getattr(a, "waf_action", None),
            confirm_shared_network=getattr(a, "confirm_shared_network", False),
        )  # fmt: skip
        print(f"{a.id}: {done}" + (f" until {_date(expires)}" if expires else ""))
        return 0

    return apply_change


def _report(c: Core, a: argparse.Namespace) -> int:
    for s in _services(c.cfg, a.service):
        ps = [p for p in c.db.proposals(s.name) if p["rule"]]
        n = Counter(p["status"] for p in ps)
        good = n["approved"] + n["expired"] + n["handled_elsewhere"]
        bad_ones = n["rejected"] + n["legitimate"]
        hit = f"{100 * good / (good + bad_ones):.0f}%" if good + bad_ones else "no data"
        print(f"{s.name}: {len(ps)} rules proposed, {n['pending']} pending, {good} approved, "
              f"{bad_ones} rejected or legitimate. Hit rate: {hit}.")  # fmt: skip
    return 0


def _paths(c: Core, a: argparse.Namespace) -> int:
    """Suggests prefixes from paths that have answered well."""
    (s,) = _services(c.cfg, a.service)
    v = c.read_window(s, s.cutoff(int(time.time())) - s.window_minutes * 60)
    n: Counter[str] = Counter()
    t = v.traffic()
    paths = t.full_path.tolist() if t.full_path is not None and t.total else []
    for path, requests, errors in zip(paths, t.n.tolist(), t.e4xx.tolist(), strict=False):
        if not errors:
            n["/" + path.strip("/").split("/")[0]] += requests
    for prefix, k in n.most_common(30):
        if prefix != "/" and k >= 0.005 * v.valid_count:
            print(f"{100 * k / v.valid_count:5.1f}%  {prefix}")
    return 0


def _backfill(c: Core, a: argparse.Namespace) -> int:
    for s in _services(c.cfg, a.service):
        print(f"{s.name}: {c.backfill(s, a.days or s.baseline_days)} new windows")
    return 0


def _deployment(c: Core, a: argparse.Namespace) -> int:
    (s,) = _services(c.cfg, a.service)
    _signer(c, a.person, s.tenant)
    now = int(time.time())
    # the current window and those not yet read are covered too
    since = now - (s.window_minutes + s.delay_minutes) * 60
    c.db.open_deployment(s.name, since, now + a.hours * 3600, a.person, a.reason)
    print(f"{s.name}: no new rules until {_date(now + a.hours * 3600)}. Alerts stay active.")
    return 0


_DEMO_END = """
This was a demonstration on a temporary database, which is gone: there is nothing left to approve.
With your own configuration, a proposal is decided with its identifier:
  oaw approve ID --person NAME --reason "WHY"
To click through alerts and decisions with simulated clients:
  oaw server --demo"""


def _demo(a: argparse.Namespace) -> int:
    from oaw.simulator import PATHS, SENSITIVE, week, window

    now = int(time.time()) // 600 * 600
    print("Generating a week of simulated traffic and a scanner in the last ten minutes...")
    with tempfile.TemporaryDirectory() as d:
        file_path = Path(d) / "traffic.jsonl"
        current = now - 600
        with file_path.open("w") as f:
            for t, e in [*week(1, current), *((current, e) for e in window("scanner", 7))]:
                f.write(json.dumps({"time": t, **{k: v for k, v in e.items() if k != "hostile"}}) + "\n")
        # with the default WAF the "Deploy to" block is shown filled in, with the zone of the examples
        where = {"zone": "0123456789abcdef0123456789abcdef", "target": {"zone_name": "shop.example.com"}}
        cfg = parse_config({"database": f"{d}/demo.db", "services": {"shop": {
            "waf": a.waf, "domain": "shop.example.com", "paths": PATHS, "sensitive_paths": SENSITIVE,
            "delay_minutes": 0, "source": {"type": "file", "path": str(file_path)},
            **(where if a.waf == "cloudflare" else {})}}})  # fmt: skip
        c = Core(cfg, {})
        c.decide_hint = False  # the database goes with the temporary folder: there is nothing to decide on afterwards
        s = cfg.services["shop"]
        _load_at_once(c, s, current)
        c.process(s, current)
        c.notify_pending()
        c.db.close()
    print(_DEMO_END)
    return 0


def _load_at_once(c: Core, s: Service, until: int) -> None:
    """Reads the file only once. With a SIEM, "backfill" is used, window by window."""
    from oaw.model import Normalizer, WindowBuilder
    from oaw.sources import rename_fields

    norm = Normalizer(s.paths, s.ua_tokens)
    windows: dict[int, WindowBuilder] = {}
    for reg in c.source(s).read(0, until):
        windows.setdefault(reg["time"], WindowBuilder(norm, with_status=s.has_status)).add_event(
            rename_fields(reg, s.field_names)
        )
    with c.db.transaction():
        for start, v in windows.items():
            t = v.traffic().aggregate()
            c.db.save_window(s.name, start, t, "history", norm.fingerprint, minutes=s.window_minutes)


def _evaluate(a: argparse.Namespace) -> int:
    from oaw.evaluation import evaluate_scenarios

    if a.explanations:
        print(json.dumps(_evaluate_explanations(a), indent=2, ensure_ascii=False))
        return 0
    if a.realistic:
        from oaw.realistic import as_table, evaluate_realistic

        found = evaluate_realistic(a.realistic, a.seed, waf=a.waf)
        print(json.dumps(found, indent=2, ensure_ascii=False) if a.json else as_table(found))
        return 0
    print(json.dumps(evaluate_scenarios(a.waf, a.repetitions or 60, a.seed), indent=2, ensure_ascii=False))
    return 0


def _evaluate_explanations(a: argparse.Namespace) -> dict[str, Any]:
    """With the agents of the configuration, also those assigned in the console."""
    from oaw.evaluation import evaluate_explanations
    from oaw.review import Panel

    env = read_secrets(a.config)
    cfg = load(a.config, env)
    if cfg.soc:
        db = Store(cfg.database)
        try:
            cfg = soc_config(cfg, db)
        finally:
            db.close()
    if not any(cfg.agents.values()):
        raise ConfigError("no agent has a model: fill in [llm], or [models.<name>] and [agents]")
    panel = Panel(cfg.models, cfg.agents, env, timeout=cfg.review_timeout, budget=cfg.review_budget, network=cfg.network,
                  from_web=cfg.models_from_web)  # fmt: skip
    return evaluate_explanations(panel, a.waf, a.repetitions or 3, a.seed, a.language)


def _is_soc(path: Path) -> bool:
    try:
        return bool(tomllib.loads(path.read_text(encoding="utf-8")).get("mode") == "soc")
    except (OSError, ValueError):
        return False  # if it cannot be read, the panel will explain it


def _panel(a: argparse.Namespace) -> int:
    from oaw.panel import serve

    if not a.demo and _is_soc(Path(a.config)):  # saving in the wizard would overwrite the SOC configuration
        raise ConfigError("the panel is for local mode and this configuration is for SOC mode")
    return serve(Path(a.config), a.port, demo=a.demo, open_browser=not a.no_browser)


def _server(a: argparse.Namespace) -> int:
    from oaw.server import serve

    return serve(
        Path(a.config), a.listen, cert=a.cert, key=a.key, names=a.name or [],
        behind_proxy=a.behind_proxy, demo=a.demo,
    )  # fmt: skip


# --- commands that only need the database ------------------------------------------


def _soc_only(cfg: Config) -> None:
    if not cfg.soc:
        raise ConfigError('this command is for SOC mode: set mode = "soc" in the configuration')


def _secrets_file(a: argparse.Namespace) -> Path:
    return Path(a.config).with_name("secrets.env")


def _audit_verify(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    problems = db.verify_audit()
    for x in problems:
        print(x)
    print(f"{len(problems)} problems" if problems else "The audit log adds up.")
    return 1 if problems else 0


def _tenants(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    _soc_only(cfg)
    inv = Inventory(db, "console")
    if a.action == "add":
        inv.add_tenant(a.id, a.name, contact=a.contact, use_llm=not a.no_llm)
        print(f"{a.id}: added")
    elif a.action in ("disable", "remove"):
        inv.deactivate_tenant(a.id)
        prune_secrets(db, cfg, _secrets_file(a))
        print(f"{a.id}: disabled. History and audit log are kept; its secrets are not.")
    elif a.action == "purge":
        if not a.yes:
            raise ConfigError(f"this erases everything of {a.id} and cannot be undone: repeat with --yes")
        purge_tenant(db, cfg, _secrets_file(a), a.id, "console", force=a.force)
        print(f"{a.id}: purged")
    else:
        entries = inv.tenants()
        for x in entries:
            active_items = sum(s["active"] for s in inv.services(x["id"]))
            status = "active" if x["active"] else "removed"
            print(
                f"{x['id']}  {x['name']}  {status}  {active_items} services  {'with' if x['use_llm'] else 'without'} model"
            )
        if not entries:
            print("There are no tenants.")
    return 0


_IUTF8 = 0x4000  # not in ``termios``; the same bit in Linux and macOS


def _typed_line(fd: int) -> bytes:
    """A line from the terminal, without showing it."""
    before = termios.tcgetattr(fd)
    hidden = termios.tcgetattr(fd)
    hidden[3] &= ~termios.ECHO
    # the terminal of a container may not know that it is in UTF-8: a backspace then takes away half a letter
    hidden[0] |= _IUTF8
    termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
    try:
        return _line(lambda: os.read(fd, 1))
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, before)
        os.write(fd, b"\n")


def _line(read: Callable[[], bytes]) -> bytes:
    out = bytearray()
    while (c := read()) and c != b"\n":
        out += c
    if not c and not out:
        raise ConfigError("no password was given")
    return bytes(out)


def _read_password(prompt: str) -> str:
    """Reads bytes and decodes them here: ``getpass`` ends in a traceback when they are not valid text."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:  # without a terminal: from a pipe
        print(prompt, end="", file=sys.stderr, flush=True)
        raw = _line(lambda: sys.stdin.buffer.read(1)).removesuffix(b"\r")
    else:
        try:
            os.write(fd, prompt.encode())
            raw = _typed_line(fd)
        finally:
            os.close(fd)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigError(
            "the password could not be read: a letter arrived incomplete or the terminal does not use UTF-8. Type it "
            "again without correcting it, or use only unaccented letters, digits and signs"
        ) from e


def _ask_password() -> str:
    password = _read_password("Password: ")
    if password != _read_password("Repeat the password: "):
        raise ConfigError("the passwords do not match")
    return password


def _utc(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%MZ")


def _tenants_of(u: User) -> str:
    return ",".join(f"{t}(read-only)" if t in u.read_only else t for t in u.tenants) or "none"


def _comma_list(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


def _profile_named(auth: Auth, name: str) -> Profile:
    wanted = " ".join(name.split()).casefold()
    for x in auth.profiles():
        if x.name.casefold() == wanted:
            return x
    raise NotFoundError(msg("profile_missing"))


def _profiles(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    _soc_only(cfg)
    auth = Auth(db, "console")
    if a.action == "add":
        auth.add_profile(a.name, a.role, _comma_list(a.tenants))
        print(f"{a.name}: added")
    elif a.action == "change":
        tenants = None if a.tenants is None else _comma_list(a.tenants)
        x = auth.update_profile(_profile_named(auth, a.name).id, name=a.rename, role=a.role, tenants=tenants)
        users = ", ".join(auth.profile_users(x.id)) or "nobody"
        print(f"{x.name}: {x.role}, tenants: {','.join(x.tenants) or 'none'}. Applies to: {users}")
    elif a.action == "remove":
        auth.remove_profile(_profile_named(auth, a.name).id)
        print(f"{a.name}: removed")
    else:
        entries = auth.profiles()
        for x in entries:
            users = ",".join(auth.profile_users(x.id)) or "nobody"
            print(f"{x.name}  {x.role}  tenants: {','.join(x.tenants) or 'none'}  users: {users}")
        if not entries:
            print("There are no profiles.")
    return 0


def _users(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    _soc_only(cfg)
    auth = Auth(db, "console")
    if a.action == "add":
        tenants = _comma_list(a.tenants)
        profiles = [_profile_named(auth, x).id for x in a.profile or []]
        auth.add_user(a.name, _ask_password(), a.role or "", tenants, profiles=profiles)
        print(f"{a.name}: added")
    elif a.action == "profile":
        u = auth.update_user(a.name, profiles=[] if a.none else [_profile_named(auth, x).id for x in a.profiles])
        print(f"{u.name}: {u.role}, tenants: {_tenants_of(u)}")
    elif a.action == "password":
        auth.user(a.name)
        auth.change_password(a.name, _ask_password())
        print(f"{a.name}: password changed and sessions closed")
    elif a.action == "totp-reset":
        auth.totp_disable(a.name, detail="command line")
        print(f"{a.name}: second factor turned off and sessions closed; they can set it up again from the console")
    elif a.action in ("disable", "remove"):
        auth.disable(a.name)
        print(f"{a.name}: disabled")
    elif a.action == "tokens":
        tokens = auth.tokens(auth.user(a.name).name)
        for k in tokens:
            used = f"last used {_utc(k.last_used)} from {k.last_ip or '?'}" if k.last_used else "never used"
            print(f"{k.id}  {k.scope:6}  {k.state():7}  expires {_utc(k.expires)}  {used}  {k.name}")
        if not tokens:
            print(f"{a.name} has no API tokens.")
    elif a.action == "token-revoke":
        k = auth.revoke_token(a.id)
        print(f"{k.id}: revoked ({k.user}, {k.name})")
    else:
        entries = auth.users()
        names = {x.id: x.name for x in auth.profiles()}
        for u in entries:
            their_own = "all" if u.role == "admin" else _tenants_of(u)
            given = f"  profiles: {', '.join(names[x] for x in u.profiles)}" if u.profiles else ""
            print(f"{u.name}  {u.role}  tenants: {their_own}  {'active' if u.active else 'removed'}{given}")
        if not entries:
            print("There are no users.")
    return 0


def _backup(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    db.copy_to(a.destination)
    print(f"Copied to {a.destination}. Secrets are not inside: keep secrets.env separately.")
    return 0


def _since(text: str) -> int:
    try:
        t = datetime.fromisoformat(text)
    except ValueError as e:
        raise ConfigError("--since: use YYYY-MM-DD or an ISO 8601 date") from e
    return int((t if t.tzinfo else t.replace(tzinfo=UTC)).timestamp())


def _export_command(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    """One line per proposal created and another per decision taken since the date. Times in UTC seconds."""
    since, tenants = _since(a.since), None if a.tenant is None else [a.tenant]
    field_names = ("id", "tenant", "service", "window_start", "created", "last_seen", "times", "decision", "status", "priority",
                   "assignee", "expires", "data")  # fmt: skip
    languages = {x["id"]: x["language"] for x in Inventory(db).tenants()}
    for p in reversed(db.proposals(tenants=tenants)):
        if p["created"] >= since:
            row = {"type": "proposal", **{k: p[k] for k in field_names}}
            row |= {"rule": p["rule"].as_dict() if p["rule"] else None, "applied": bool(p["applied"])}
            row |= {"brief": brief_of(p, languages.get(p["tenant"], "en")), "panel": panel_of(p)}
            row["applied_manually"] = bool((p["applied"] or {}).get("manual"))
            print(json.dumps(row, ensure_ascii=False))
    for x in db.decision_history(tenants, since):
        row = {"type": "decision", **{k: x[k] for k in ("proposal", "tenant", "service", "date", "person")}}
        print(json.dumps(row | {"action": x["action"], "reason": x["reason"]}, ensure_ascii=False))
    return 0


_PERSON_HELP = "who decides; free text, not authenticated: the access control is that of the machine"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="oaw",
        description=(
            f"{PRODUCT}: detects anomalous web traffic in your logs and proposes WAF rules for a person to approve."
        ),
    )
    p.add_argument("--version", action="version", version=f"{PRODUCT} {__version__}")
    p.add_argument(
        "-c",
        "--config",
        default=os.environ.get("OAW_CONFIG", "oaw.toml"),
        help="configuration file (default: $OAW_CONFIG, or oaw.toml in this folder)",
    )
    p.add_argument("--log-json", action="store_true", help="logs as JSON")
    p.add_argument("-v", "--verbose", action="store_true", help="debug log, with the detail of errors")
    sub = p.add_subparsers(dest="command", required=True)

    def command(
        name: str, func: Any, help_text: str, *, with_config: bool = True, db_only: bool = False
    ) -> argparse.ArgumentParser:
        q = sub.add_parser(name, help=help_text, description=help_text)
        q.set_defaults(func=func, with_config=with_config, db_only=db_only)
        return q

    q = command("demo", _demo, "full example with simulated traffic, nothing to configure", with_config=False)
    q.add_argument("--waf", choices=CONDITIONS, default="cloudflare", help="WAF the rule is written for")
    q = command("evaluate", _evaluate, "measures the engine against simulated scenarios", with_config=False)
    q.add_argument("--waf", choices=CONDITIONS, default="cloudflare", help="WAF whose conditions are used")
    q.add_argument("--repetitions", type=int, help="of each scenario: 60 by default, 3 with --explanations")
    q.add_argument("--seed", type=int, default=900_000, help="seed of the simulated traffic (default: 900000)")
    q.add_argument(
        "--explanations", action="store_true", help="measures the configured models instead, on the same scenarios"
    )
    q.add_argument("--language", choices=LANGUAGES, default="en", help="language of the explanations")
    q.add_argument(
        "--realistic", nargs="?", const="standard", choices=("quick", "standard", "full"),
        help="long-tailed, bursty, seasonal and sampled traffic instead, with damage measured on the next week",
    )  # fmt: skip
    q.add_argument("--json", action="store_true", help="with --realistic: the whole result instead of the table")
    q = command("panel", _panel, "wizard and web panel on this machine: choose SIEM, WAF, domains and model")
    q.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default: 8765)")
    q.add_argument("--demo", action="store_true", help="with a simulated account and traffic")
    q.add_argument("--no-browser", action="store_true", help="do not open the browser")
    q = command("server", _server, "SOC mode: web and API for several tenants and analysts")
    q.add_argument(
        "--listen", default="127.0.0.1:8765", metavar="ADDRESS:PORT", help="where to listen (default: 127.0.0.1:8765)"
    )
    q.add_argument("--cert", help="TLS certificate in PEM")
    q.add_argument("--key", help="private key of the certificate")
    q.add_argument("--name", action="append", help="name it is reached by; can be repeated")
    q.add_argument("--behind-proxy", action="store_true", help="a reverse proxy does the TLS")
    q.add_argument("--demo", action="store_true", help="with two simulated tenants and a simulated account")
    command("check", _check, "validates the configuration and tries the SIEM and the LLM")
    q = command("backfill", _backfill, "loads history from the SIEM without raising alerts")
    q.add_argument("--service", help="only this service (default: all)")
    q.add_argument(
        "--days", type=int, choices=range(1, 61), metavar="1-60", help="days to load (default: those of the baseline)"
    )
    q = command("run", _run, "processes pending windows and notifies")
    q.add_argument("--loop", action="store_true", help="does not end: checks every minute for a new window")
    q = command("health", _health, "exits with an error if some service is behind, failing or without data")
    q.add_argument(
        "--live", action="store_true",
        help="only whether the process is up and advancing, whatever the state of each service: for a container healthcheck",
    )  # fmt: skip
    q.add_argument(
        "--url", metavar="URL", help="with --live: ask the server at http://HOST:PORT instead of the database"
    )
    q = command("unknown-rules", _unknown_rules, "rules found in a WAF with the mark of this installation and no alert")
    q.add_argument("--remove", action="append", metavar="ID", help="delete this one from the WAF; can be repeated")
    q.add_argument("--person", help=_PERSON_HELP)
    q.add_argument("--yes", action="store_true", help="really do it")
    q = command("proposals", _proposals, "lists the proposals")
    q.add_argument("--service", help="only this service")
    q.add_argument("--status", choices=STATUSES, help="only those in this status")
    q.add_argument("--json", action="store_true", help="one JSON object per line, with the fields of the text output")
    q = command("show", _show, "shows a proposal with its rule and its history")
    q.add_argument("id", help="identifier of the proposal, as listed by 'oaw proposals'")
    q.add_argument("--waf", choices=CONDITIONS, help="translate to another WAF")
    q.add_argument("--rule-only", action="store_true", help="only the rule, to copy or pipe it")
    for name, action, done, help_text in (
        ("approve", "approve", "approved", "approves a rule with an expiry date"),
        (
            "reject",
            "reject",
            "rejected",
            "discards a proposal and returns its traffic to the baseline (same effect as legitimate)",
        ),
        (
            "legitimate",
            "legitimate",
            "legitimate",
            "closes the alert as legitimate traffic and returns it to the baseline",
        ),
        (
            "handled-elsewhere",
            "handled_elsewhere",
            "attack handled elsewhere",
            "closes the alert as an attack handled outside OAW",
        ),
        ("mark-applied", "mark_applied", "marked as applied", "records that the approved rule was added by hand"),
        ("mark-withdrawn", "mark_withdrawn", "marked as withdrawn", "records that the rule added by hand was removed"),
    ):
        q = command(name, _review(action, done), help_text)
        q.add_argument("id", help="identifier of the proposal, as listed by 'oaw proposals'")
        q.add_argument("--person", required=True, help=_PERSON_HELP)
        q.add_argument("--reason", required=True, help="why; kept in the history")
        if action in ("approve", "mark_applied"):
            q.add_argument("--ticket", default="", help="ticket of the change")
        if action == "approve":
            q.add_argument(
                "--hours",
                type=int,
                choices=range(1, 721),
                metavar="1-720",
                help="hours until the rule expires (default: expiry_hours of the configuration, 24)",
            )
            q.add_argument("--apply", action="store_true", help="also creates the rule in Cloudflare")
            q.add_argument(
                "--alternative",
                type=int,
                choices=range(choices.MAX_OPTIONS),
                metavar="0-2",
                help="which of the rules measured for the alert: 0 is the proposed one (default)",
            )
            q.add_argument(
                "--waf-action",
                help="action of the WAF of the service for this rule (default: the one set for the service)",
            )
            q.add_argument(
                "--confirm-shared-network",
                action="store_true",
                help="you have seen that the rule reaches a network whose addresses unrelated people share",
            )
    q = command("deployment", _deployment, "announces a release: there will be alerts, but no rules")
    q.add_argument("--service", required=True, help="service that is being released")
    q.add_argument(
        "--hours", type=int, choices=range(1, 169), metavar="1-168", default=4, help="how long it lasts (default: 4)"
    )
    q.add_argument("--person", required=True, help=_PERSON_HELP)
    q.add_argument("--reason", required=True, help="what is released; kept in the history")
    q = command("report", _report, "hit rate according to the team's reviews")
    q.add_argument("--service", help="only this service")
    q = command("paths", _paths, "suggests path prefixes from the last window")
    q.add_argument("--service", required=True, help="service whose last window is read")

    q = command("tenants", _tenants, "SOC mode: add, disable and list tenants", db_only=True)
    actions = q.add_subparsers(dest="action")
    x = actions.add_parser("purge", help="erases everything of a tenant for good: history, alerts, audit and secrets")
    x.add_argument("id", help="identifier of the tenant")
    x.add_argument("--yes", action="store_true", help="really do it")
    x.add_argument("--force", action="store_true", help="also if it still has rules in a WAF")
    x = actions.add_parser("add", help="adds a tenant")
    x.add_argument("id", help="identifier: lowercase letters, digits and hyphens")
    x.add_argument("--name", required=True, help="name shown in the console")
    x.add_argument("--contact", default="", help="who to call at the client (free text)")
    x.add_argument("--no-llm", action="store_true", help="its traffic is not summarised for any model")
    x = actions.add_parser("disable", aliases=["remove"], help="stops watching a tenant, without deleting anything")
    x.add_argument("id", help="identifier of the tenant")
    actions.add_parser("list", help="lists the tenants")

    q = command("users", _users, "SOC mode: add, password, disable and list users and their API tokens", db_only=True)
    actions = q.add_subparsers(dest="action")
    x = actions.add_parser("add", help="adds a user; the password is asked for on the keyboard")
    x.add_argument("name", help="user name")
    access = x.add_mutually_exclusive_group(required=True)
    access.add_argument("--role", choices=ROLES, help="what the user may do")
    access.add_argument("--profile", action="append", help="access profile that gives role and tenants; repeatable")
    x.add_argument("--tenants", default="", help="tenants the user sees, comma separated (with --role)")
    x = actions.add_parser("profile", help="sets the access profiles of a user, or takes them away")
    x.add_argument("name", help="user name")
    which = x.add_mutually_exclusive_group(required=True)
    which.add_argument("profiles", nargs="*", default=[], help="names of the profiles they are to have")
    which.add_argument("--none", action="store_true", help="no profiles: keeps the role and tenants they have now")
    actions.add_parser("password", help="changes the password").add_argument("name", help="user name")
    x = actions.add_parser("totp-reset", help="turns off the second factor of a user who lost the device")
    x.add_argument("name", help="user name")
    x = actions.add_parser("disable", aliases=["remove"], help="deactivates a user, without deleting anything")
    x.add_argument("name", help="user name")
    x = actions.add_parser("tokens", help="lists the API tokens of a user; they are created in the console")
    x.add_argument("name", help="user name")
    x = actions.add_parser("token-revoke", help="revokes an API token by its id")
    x.add_argument("id", help="the twelve characters after oaw_, as listed by 'oaw users tokens NAME'")
    actions.add_parser("list", help="lists the users")

    q = command("profiles", _profiles, "SOC mode: access profiles, sets of tenants given to users", db_only=True)
    actions = q.add_subparsers(dest="action")
    for verb, text in (("add", "creates a profile"), ("change", "changes a profile and everyone who has it")):
        x = actions.add_parser(verb, help=text)
        x.add_argument("name", help="name of the profile")
        x.add_argument("--role", required=verb == "add", choices=PROFILE_ROLES, help="what its users may do")
        x.add_argument("--tenants", required=verb == "add", help="tenants, comma separated")
    x.add_argument("--rename", help="new name")
    x = actions.add_parser("remove", help="removes a profile that nobody has")
    x.add_argument("name", help="name of the profile")
    actions.add_parser("list", help="lists the profiles")

    q = command("backup", _backup, "hot backup of the database", db_only=True)
    q.add_argument("destination", help="file to write the copy to")
    command("audit-verify", _audit_verify, "checks that the audit log has not been edited by hand", db_only=True)
    q = command("export", _export_command, "proposals and decisions as JSON lines, for the SIEM", db_only=True)
    q.add_argument("--since", required=True, metavar="DATE", help="first day to export, as YYYY-MM-DD")
    q.add_argument("--tenant", help="only this tenant (default: all)")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonFormatter() if a.log_json else logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, handlers=[handler], force=True)
    try:
        if not a.with_config:
            return int(a.func(a))
        if a.command in ("panel", "server"):
            return int(a.func(a))
        env = read_secrets(a.config)
        a.base = load(a.config, env)
        db = Store(a.base.database)
        try:
            if a.db_only:
                return int(a.func(a.base, db, a))
            if a.command == "health" and (
                a.live or a.url
            ):  # before the inventory: one broken client is not its business
                return _live(db, a)
            cfg = soc_config(a.base, db) if a.base.soc else a.base
            return int(a.func(Core(cfg, env, store=db), a))
        finally:
            db.close()
    except OAWError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except BrokenPipeError:  # whoever was reading, such as "head", has had enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    except (OSError, ValueError, OverflowError, EOFError, sqlite3.Error) as e:
        # a file that cannot be written, a number out of range, a text that is not UTF-8. Anything else is a bug of the
        # program and keeps its traceback
        log.debug("%s", type(e).__name__, exc_info=True)
        print(f"Error: {' '.join(str(e).split()) or type(e).__name__} (use -v for the details)", file=sys.stderr)
        return 2
