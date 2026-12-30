"""Command line."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import tempfile
import threading
import time
import tomllib
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from centinela import __version__
from centinela.auth import ROLES, Auth
from centinela.compilers import CONDITIONS
from centinela.config import Config, Service, load, parse_config, read_secrets
from centinela.engine import Result, Shift
from centinela.errors import CentinelaError, ConfigError
from centinela.inventory import Inventory, soc_config
from centinela.secrets_cleanup import prune_secrets, purge_tenant
from centinela.service import Centinela
from centinela.store import STATUSES, Store

log = logging.getLogger("centinela")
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


def _check_service(c: Centinela, s: Service, now: int) -> None:
    v = c.read_window(s, s.cutoff(now) - s.window_minutes * 60)
    missing_ones = [f"{x['field']} ({x['percentage']:.0f}%)" for x in c.missing_fields(s, v)]
    if missing_ones:
        print(f"{s.name}: fields missing from the records: {', '.join(missing_ones)}.")
    if not v.valid_count:
        raise CentinelaError("the query works, but the last window has no records")
    print(f"{s.name}: {v.valid_count} requests, {v.invalid} unreadable, "
          f"{100 * v.without_ja4 / v.valid_count:.0f}% without JA4, {100 * v.without_asn / v.valid_count:.0f}% without ASN. "
          f"Destination: {s.waf} ({', '.join(s.allowed_conditions)}).")  # fmt: skip


def _check_llm(c: Centinela) -> None:
    if c.llm:
        test_run = Result(
            "", [Shift("asn", 64505, 0.001, 0.3, 1.1)], {"probing": True, "errors": True},
            {"requests": 900, "clients": 2, "pct_4xx": 85.0},
        )  # fmt: skip
        o = c.llm.give_opinion(test_run)
        print(f"LLM: {o.verdict}. {o.explanation}")


def _check(c: Centinela, a: argparse.Namespace) -> int:
    """Tries everything even if something fails, to see at once what has to be fixed."""
    now, bad = int(time.time()), len(c.cfg.errors)
    tests = [(s.name, partial(_check_service, c, s, now)) for s in c.cfg.services.values()]
    for name, test_run in [*tests, ("LLM", partial(_check_llm, c))]:
        try:
            test_run()
        except CentinelaError as e:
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


def _fill(c: Centinela) -> int:
    """After a long stop, the gap is loaded as history before anything is analyzed. Returns the failures."""
    failures = 0
    for s in c.cfg.services.values():
        try:
            c.fill_gap(s, int(time.time()))
        except CentinelaError as e:
            failures += 1
            log.error("%s: could not fill the history gap: %s", s.name, e)
    return failures


def _run(c: Centinela, a: argparse.Namespace) -> int:
    c.workers = c.cfg.workers
    try:
        return _passes(c, a)
    finally:
        c.shutdown_workers()


def _passes(c: Centinela, a: argparse.Namespace) -> int:
    if not a.loop:
        failures = _fill(c)
        return 1 if c.cycle() or failures or c.cfg.errors else 0
    halt = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: halt.set())
    log.info("running with %d services", len(c.cfg.services))
    c.should_stop = halt.is_set
    _fill(c)
    while not halt.is_set():
        try:
            if c.cfg.soc:
                _reload(c, a)
            c.cycle()
        except Exception:  # the loop survives, and "health" warns if it stops advancing
            log.exception("failed cycle")
        halt.wait(60)
    log.info("orderly shutdown")
    return 0


def _reload(c: Centinela, a: argparse.Namespace) -> None:
    """Picks up additions, removals and new secrets without restarting."""
    cfg, env = soc_config(a.base, c.db), read_secrets(a.config)
    if cfg != c.cfg or env != c.env:
        c.reload(cfg, env)


def _health(c: Centinela, a: argparse.Namespace) -> int:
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
    return 1 if bad or c.cfg.errors else 0


def _proposals(c: Centinela, a: argparse.Namespace) -> int:
    entries = c.db.proposals(a.service, a.status)
    for p in entries:
        print(f"{p['id']}  {_date(p['window_start'])}  {p['service']}  {p['status']}  x{p['times']}  "
              f"{p['rule'] or 'no rule: ' + p['data']['reason']}")  # fmt: skip
    if not entries:
        print("There are no proposals.")
    return 0


def _client_name(c: Centinela, tenant: str) -> str:
    return str(Inventory(c.db).tenant(tenant)["name"]) if c.cfg.soc else ""


def _show(c: Centinela, a: argparse.Namespace) -> int:
    p = c.db.proposal(a.id)
    rule = c.compile_rule(p, a.waf)
    if a.rule_only:
        if not rule:
            raise CentinelaError("this alert has no rule")
        print(rule.body)
        return 0
    from centinela.notifications import ConsoleChannel

    ConsoleChannel().send({**p, "deploy_to": c.deploy_to(p, _client_name(c, p["tenant"]), a.waf)}, rule)
    for x in c.db.audit(a.id):
        print(f"{_date(x['date'])}  {x['person']}: {x['action']}. {x['reason']}")
    return 0


def _signer(c: Centinela, person: str, tenant: str) -> None:
    """In SOC mode the audit log carries real users, not free text."""
    if c.cfg.soc and not Auth(c.db).user(person).can("decide", tenant):
        raise ConfigError(f"{person} cannot decide on {tenant}")


def _review(action: str, done: str) -> Any:
    def apply_change(c: Centinela, a: argparse.Namespace) -> int:
        if c.cfg.soc:
            _signer(c, a.person, c.db.proposal(a.id)["tenant"])
        real_action = "apply" if action == "approve" and a.apply else action
        ticket = getattr(a, "ticket", "")
        expires = c.resolve(a.id, real_action, a.person, a.reason, getattr(a, "hours", None), ticket=ticket)
        print(f"{a.id}: {done}" + (f" until {_date(expires)}" if expires else ""))
        return 0

    return apply_change


def _report(c: Centinela, a: argparse.Namespace) -> int:
    for s in _services(c.cfg, a.service):
        ps = [p for p in c.db.proposals(s.name) if p["rule"]]
        n = Counter(p["status"] for p in ps)
        good = n["approved"] + n["expired"] + n["handled_elsewhere"]
        bad_ones = n["rejected"] + n["legitimate"]
        hit = f"{100 * good / (good + bad_ones):.0f}%" if good + bad_ones else "no data"
        print(f"{s.name}: {len(ps)} rules proposed, {n['pending']} pending, {good} approved, "
              f"{bad_ones} rejected or legitimate. Hit rate: {hit}.")  # fmt: skip
    return 0


def _paths(c: Centinela, a: argparse.Namespace) -> int:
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


def _backfill(c: Centinela, a: argparse.Namespace) -> int:
    for s in _services(c.cfg, a.service):
        print(f"{s.name}: {c.backfill(s, a.days or s.baseline_days)} new windows")
    return 0


def _deployment(c: Centinela, a: argparse.Namespace) -> int:
    (s,) = _services(c.cfg, a.service)
    _signer(c, a.person, s.tenant)
    now = int(time.time())
    # the current window and those not yet read are covered too
    since = now - (s.window_minutes + s.delay_minutes) * 60
    c.db.open_deployment(s.name, since, now + a.hours * 3600, a.person, a.reason)
    print(f"{s.name}: no new rules until {_date(now + a.hours * 3600)}. Alerts stay active.")
    return 0


def _demo(a: argparse.Namespace) -> int:
    from centinela.simulator import PATHS, SENSITIVE, week, window

    now = int(time.time()) // 600 * 600
    print("Generating a week of simulated traffic and a scanner in the last ten minutes...")
    with tempfile.TemporaryDirectory() as d:
        file_path = Path(d) / "traffic.jsonl"
        current = now - 600
        with file_path.open("w") as f:
            for t, e in [*week(1, current), *((current, e) for e in window("scanner", 7))]:
                f.write(json.dumps({"time": t, **{k: v for k, v in e.items() if k != "hostile"}}) + "\n")
        cfg = parse_config({"database": f"{d}/demo.db", "services": {"shop": {
            "waf": a.waf, "paths": PATHS, "sensitive_paths": SENSITIVE, "delay_minutes": 0,
            "source": {"type": "file", "path": str(file_path)}}}})  # fmt: skip
        c = Centinela(cfg, {})
        s = cfg.services["shop"]
        _load_at_once(c, s, current)
        c.process(s, current)
        c.notify_pending()
        c.db.close()
    return 0


def _load_at_once(c: Centinela, s: Service, until: int) -> None:
    """Reads the file only once. With a SIEM, "backfill" is used, window by window."""
    from centinela.model import Normalizer, WindowBuilder
    from centinela.sources import rename_fields

    norm = Normalizer(s.paths, s.ua_tokens)
    windows: dict[int, WindowBuilder] = {}
    for reg in c.source(s).read(0, until):
        windows.setdefault(reg["time"], WindowBuilder(norm)).add_event(rename_fields(reg, s.field_names))
    with c.db.transaction():
        for start, v in windows.items():
            t = v.traffic().aggregate()
            c.db.save_window(s.name, start, t, "history", norm.fingerprint, minutes=s.window_minutes)


def _evaluate(a: argparse.Namespace) -> int:
    from centinela.evaluation import evaluate_scenarios

    print(json.dumps(evaluate_scenarios(a.waf, a.repetitions, a.seed), indent=2, ensure_ascii=False))
    return 0


def _is_soc(path: Path) -> bool:
    try:
        return bool(tomllib.loads(path.read_text(encoding="utf-8")).get("mode") == "soc")
    except (OSError, ValueError):
        return False  # if it cannot be read, the panel will explain it


def _panel(a: argparse.Namespace) -> int:
    from centinela.panel import serve

    if not a.demo and _is_soc(Path(a.config)):  # saving in the wizard would overwrite the SOC configuration
        raise ConfigError("the panel is for local mode and this configuration is for SOC mode")
    return serve(Path(a.config), a.port, demo=a.demo, open_browser=not a.no_browser)


def _server(a: argparse.Namespace) -> int:
    from centinela.server import serve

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
    elif a.action == "remove":
        inv.deactivate_tenant(a.id)
        prune_secrets(db, cfg, _secrets_file(a))
        print(f"{a.id}: removed. History and audit log are kept; its secrets are not.")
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


def _ask_password() -> str:
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat the password: "):
        raise ConfigError("the passwords do not match")
    return password


def _users(cfg: Config, db: Store, a: argparse.Namespace) -> int:
    _soc_only(cfg)
    auth = Auth(db, "console")
    if a.action == "add":
        tenants = [x.strip() for x in a.tenants.split(",") if x.strip()]
        auth.add_user(a.name, _ask_password(), a.role, tenants)
        print(f"{a.name}: added")
    elif a.action == "password":
        auth.user(a.name)
        auth.change_password(a.name, _ask_password())
        print(f"{a.name}: password changed and sessions closed")
    elif a.action == "remove":
        auth.disable(a.name)
        print(f"{a.name}: removed")
    else:
        entries = auth.users()
        for u in entries:
            their_own = "all" if u.role == "admin" else ",".join(u.tenants) or "none"
            print(f"{u.name}  {u.role}  tenants: {their_own}  {'active' if u.active else 'removed'}")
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
    for p in reversed(db.proposals(tenants=tenants)):
        if p["created"] >= since:
            row = {"type": "proposal", **{k: p[k] for k in field_names}}
            row |= {"rule": p["rule"].as_dict() if p["rule"] else None, "applied": bool(p["applied"])}
            row["applied_manually"] = bool((p["applied"] or {}).get("manual"))
            print(json.dumps(row, ensure_ascii=False))
    for x in db.decision_history(tenants, since):
        row = {"type": "decision", **{k: x[k] for k in ("proposal", "tenant", "service", "date", "person")}}
        print(json.dumps(row | {"action": x["action"], "reason": x["reason"]}, ensure_ascii=False))
    return 0


def _migrate_config(a: argparse.Namespace) -> int:
    from centinela.wizard import migrate_config

    for line in migrate_config(Path(a.path)):
        print(line)
    return 0


def _program() -> str:
    """The command it was run as; ``python -m centinela`` shows the current one."""
    name = Path(sys.argv[0]).stem
    return name if name in ("oaw", "centinela") else "oaw"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=_program(), description=f"{PRODUCT}: proposes WAF rules from the logs in your SIEM."
    )
    p.add_argument("--version", action="version", version=f"{PRODUCT} {__version__}")
    p.add_argument("-c", "--config", default=os.environ.get("CENTINELA_CONFIG", "centinela.toml"))
    p.add_argument("--log-json", action="store_true", help="logs as JSON")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    def command(
        name: str, func: Any, help_text: str, *, with_config: bool = True, db_only: bool = False
    ) -> argparse.ArgumentParser:
        q = sub.add_parser(name, help=help_text, description=help_text)
        q.set_defaults(func=func, with_config=with_config, db_only=db_only)
        return q

    q = command("demo", _demo, "full example with simulated traffic, nothing to configure", with_config=False)
    q.add_argument("--waf", choices=CONDITIONS, default="cloudflare")
    q = command("evaluate", _evaluate, "measures the engine against simulated scenarios", with_config=False)
    q.add_argument("--waf", choices=CONDITIONS, default="cloudflare")
    q.add_argument("--repetitions", type=int, default=60)
    q.add_argument("--seed", type=int, default=900_000)
    q = command("panel", _panel, "wizard and web panel on this machine: choose SIEM, WAF, domains and model")
    q.add_argument("--port", type=int, default=8765)
    q.add_argument("--demo", action="store_true", help="with a simulated account and traffic")
    q.add_argument("--no-browser", action="store_true", help="do not open the browser")
    q = command("server", _server, "SOC mode: web and API for several tenants and analysts")
    q.add_argument("--listen", default="127.0.0.1:8765", metavar="ADDRESS:PORT")
    q.add_argument("--cert", help="TLS certificate in PEM")
    q.add_argument("--key", help="private key of the certificate")
    q.add_argument("--name", action="append", help="name it is reached by; can be repeated")
    q.add_argument("--behind-proxy", action="store_true", help="a reverse proxy does the TLS")
    q.add_argument("--demo", action="store_true", help="with two simulated tenants and a simulated account")
    command("check", _check, "validates the configuration and tries the SIEM and the LLM")
    q = command("backfill", _backfill, "loads history from the SIEM without raising alerts")
    q.add_argument("--service")
    q.add_argument("--days", type=int, choices=range(1, 61), metavar="1-60")
    q = command("run", _run, "processes pending windows and notifies")
    q.add_argument("--loop", action="store_true", help="does not end: checks every minute for a new window")
    command("health", _health, "ends with an error if some service is behind")
    q = command("proposals", _proposals, "lists the proposals")
    q.add_argument("--service")
    q.add_argument("--status", choices=STATUSES)
    q = command("show", _show, "shows a proposal with its rule and its history")
    q.add_argument("id")
    q.add_argument("--waf", choices=CONDITIONS, help="translate to another WAF")
    q.add_argument("--rule-only", action="store_true", help="only the rule, to copy or pipe it")
    for name, action, done, help_text in (
        ("approve", "approve", "approved", "approves a rule with an expiry date"),
        ("reject", "reject", "rejected", "discards a proposal and returns its traffic to the baseline"),
        (
            "legitimate",
            "legitimate",
            "legitimate",
            "it was legitimate traffic: closes the alert and returns to the baseline",
        ),
        (
            "handled-elsewhere",
            "handled_elsewhere",
            "attack handled elsewhere",
            "it was an attack and it has been handled",
        ),
        ("mark-applied", "mark_applied", "marked as applied", "the approved rule has already been added by hand"),
        ("mark-withdrawn", "mark_withdrawn", "marked as withdrawn", "the rule added by hand has been removed"),
    ):
        q = command(name, _review(action, done), help_text)
        q.add_argument("id")
        q.add_argument("--person", required=True)
        q.add_argument("--reason", required=True)
        if action in ("approve", "mark_applied"):
            q.add_argument("--ticket", default="", help="ticket of the change")
        if action == "approve":
            q.add_argument("--hours", type=int, choices=range(1, 721), metavar="1-720")
            q.add_argument("--apply", action="store_true", help="also creates the rule in Cloudflare")
    q = command("deployment", _deployment, "announces a release: there will be alerts, but no rules")
    q.add_argument("--service", required=True)
    q.add_argument("--hours", type=int, choices=range(1, 169), metavar="1-168", default=4)
    q.add_argument("--person", required=True)
    q.add_argument("--reason", required=True)
    q = command("report", _report, "hit rate according to the team's reviews")
    q.add_argument("--service")
    q = command("paths", _paths, "suggests path prefixes from the last window")
    q.add_argument("--service", required=True)

    q = command("tenants", _tenants, "SOC mode: add, remove and list tenants", db_only=True)
    actions = q.add_subparsers(dest="action")
    x = actions.add_parser("purge", help="erases everything of a tenant for good: history, alerts, audit and secrets")
    x.add_argument("id")
    x.add_argument("--yes", action="store_true", help="really do it")
    x.add_argument("--force", action="store_true", help="also if it still has rules in a WAF")
    x = actions.add_parser("add", help="adds a tenant")
    x.add_argument("id")
    x.add_argument("--name", required=True)
    x.add_argument("--contact", default="")
    x.add_argument("--no-llm", action="store_true", help="its traffic is not summarised for any model")
    actions.add_parser("remove", help="stops watching a tenant, without deleting anything").add_argument("id")
    actions.add_parser("list", help="lists the tenants")

    q = command("users", _users, "SOC mode: add, password, remove and list users", db_only=True)
    actions = q.add_subparsers(dest="action")
    x = actions.add_parser("add", help="adds a user; the password is asked for on the keyboard")
    x.add_argument("name")
    x.add_argument("--role", required=True, choices=ROLES)
    x.add_argument("--tenants", default="", help="comma separated")
    actions.add_parser("password", help="changes the password").add_argument("name")
    actions.add_parser("remove", help="deactivates a user").add_argument("name")
    actions.add_parser("list", help="lists the users")

    q = command("backup", _backup, "hot backup of the database", db_only=True)
    q.add_argument("destination")
    command("audit-verify", _audit_verify, "checks that the audit log has not been edited by hand", db_only=True)
    q = command("export", _export_command, "proposals and decisions as JSON lines, for the SIEM", db_only=True)
    q.add_argument("--since", required=True, metavar="DATE")
    q.add_argument("--tenant")
    q = command("migrate-config", _migrate_config, "converts a 0.4.0 configuration to the current format",
                with_config=False)  # fmt: skip
    q.add_argument("path")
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
            cfg = soc_config(a.base, db) if a.base.soc else a.base
            return int(a.func(Centinela(cfg, env, store=db), a))
        finally:
            db.close()
    except CentinelaError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
