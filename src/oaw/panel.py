"""Wizard and web panel on your own machine.

It only listens on 127.0.0.1 and asks for a one-time key per start-up. To use it on a server,
open a tunnel: ``ssh -L 8765:127.0.0.1:8765 server``.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any

from oaw import choices, queries, web, wizard
from oaw.api import _event_reason
from oaw.brief import brief_for, rule_summary
from oaw.clients.cloudflare import API, Cloudflare
from oaw.config import Config, load, parse_config, read_secrets
from oaw.errors import OAWError, public_message
from oaw.llm import ModelConnection
from oaw.messages import coded, error_body, item, msg
from oaw.notifications import SIGNAL_LABELS
from oaw.pages import page
from oaw.review import is_running, panel_of
from oaw.service import Core
from oaw.sources import capabilities
from oaw.store import DAY, EXPIRED, PENDING

log = logging.getLogger("oaw")


class Panel:
    def __init__(self, path: Path, *, demo: bool = False):
        self.path, self.demo = path, demo
        self.key = secrets.token_urlsafe(24)  # in the address that is printed: good for one visit
        self.session = secrets.token_urlsafe(24)  # what stays in the browser
        self.key_used = False
        self.account: Any = None
        self.job = {"phase": "not_configured", "detail": ""}
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        if demo:
            from oaw.demo_account import DemoAccount

            self.account = DemoAccount()
        elif path.exists():
            self.start_up()

    # --- background work -----------------------------------------------------------

    def _config(self) -> tuple[Config, dict[str, str]]:
        env = read_secrets(self.path)
        return load(self.path, env), env

    def start_up(self) -> None:
        with self._lock:
            if self._thread:
                self._stop.set()
                self._wake.set()
                self._thread.join(timeout=300)
            # each job has its own stop signal: if the previous one has not exited yet, it cannot come back to life
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._loop, args=(self._stop,), daemon=True)
            self._thread.start()

    def _loop(self, halt: threading.Event) -> None:
        c = None
        try:
            c = Core(*self._config())
            c.should_stop = halt.is_set  # also halfway through a long load
            for s in c.cfg.services.values():
                if halt.is_set():
                    return
                self.job = {"phase": "learning", "detail": msg("loading_days", days=s.baseline_days, service=s.name)}
                # the last closed window is left to be analyzed, not taken for normal
                c.backfill(s, s.baseline_days, int(time.time()) - s.window_minutes * 60)
            while not halt.is_set():
                self.job = {"phase": "analyzing", "detail": msg("checking_windows")}
                failures = c.cycle()
                when = time.strftime("%H:%M")
                self.job = (
                    {"phase": "with_errors", "detail": msg("last_check_errors", when=when)}
                    if failures
                    else {"phase": "watching", "detail": msg("last_check", when=when)}
                )
                self._wake.wait(60)
                self._wake.clear()
        except OAWError as e:
            self.job = {"phase": "stopped", "detail": public_message(e)}
            log.error("%s", e)
        except Exception:
            self.job = {"phase": "stopped", "detail": msg("unexpected_error_console")}
            log.exception("the background work has stopped")
        finally:
            if c:
                c.db.close()

    # --- actions -------------------------------------------------------------------

    def _choice(self, e: dict[str, Any]) -> dict[str, Any]:
        """In the demo, the account is the simulated one."""
        if self.demo:
            e = {
                **e,
                "cloudflare_url": self.account.url,
                "secrets": {**(e.get("secrets") or {}), "CLOUDFLARE_TOKEN": "demo"},
            }
            if (e.get("siem") or {}).get("type") == "cloudflare":
                e["siem"] = {**e["siem"], "url": self.account.url, "pause": 0}
        return e

    def zones(self, d: dict[str, Any]) -> Any:
        token = "demo" if self.demo else str(d.get("token", "")).strip()
        if not token:
            raise OAWError(msg("paste_token"))
        api = Cloudflare(token, self.account.url if self.demo else API)
        return [{"id": z.id, "name": z.name, "plan": z.plan} for z in api.zones()]

    def models(self, d: dict[str, Any]) -> Any:
        """What a provider offers, before anything is saved."""
        key = str(d.get("secret") or d.get("password") or "").strip()
        cfg = {
            "provider": d.get("provider") or d.get("type"),
            "url": d.get("url"),
            "allow_http": bool(d.get("allow_http")),
        }
        return ModelConnection("new", {**cfg, **({"secret_env": "K"} if key else {})}, {"K": key}).models()

    def test_run(self, d: dict[str, Any]) -> Any:
        """Reads the last closed window of the first domain, without storing anything."""
        cfg, sec = wizard.build(self._choice({**d, "model": {}}), ":memory:")
        c = Core(parse_config(cfg), {**os.environ, **sec})
        try:
            s = next(iter(c.cfg.services.values()))
            v = c.read_window(s, s.cutoff(int(time.time())) - s.window_minutes * 60)
            return {"domain": s.domain, "requests": v.valid_count, "unreadable": v.invalid,
                    "without_ja4": v.without_ja4, "without_asn": v.without_asn, "minutes": s.window_minutes,
                    "missing_fields": c.missing_fields(s, v)}  # fmt: skip
        finally:
            c.db.close()

    def save(self, d: dict[str, Any]) -> Any:
        prior_items = read_secrets(self.path) if self.path.exists() else {}
        cfg, sec = wizard.build(self._choice(d), str(self.path.with_name("oaw.db").resolve()))
        named = {m["secret_env"] for m in cfg.get("models", {}).values() if m.get("secret_env")}
        for k in ("CLOUDFLARE_TOKEN", "SIEM_SECRET", "ANTHROPIC_API_KEY", *sorted(named)):
            if k not in sec and prior_items.get(k):
                sec[k] = prior_items[k]
        wizard.save(self.path, cfg, sec)
        self.job = {"phase": "learning", "detail": msg("preparing_history")}
        self.start_up()
        return {}

    def decide(self, d: dict[str, Any]) -> Any:
        person, reason = str(d.get("person", "")), str(d.get("reason", ""))[:500]
        action = str(d.get("action"))
        if action == "reject" and not reason.strip():
            raise OAWError(msg("write_rejection_reason"))
        if action in ("legitimate", "handled_elsewhere") and not reason.strip():
            raise OAWError(msg("write_reason"))
        c = Core(*self._config())
        try:
            c.resolve(
                str(d["id"]), action, person, reason, ticket=str(d.get("ticket", "")),
                confirm_shared_network=d.get("confirm_shared_network") is True,
            )  # fmt: skip
        finally:
            c.db.close()
        return {}

    def review(self, d: dict[str, Any]) -> Any:
        self._wake.set()
        return {}

    def status(self, language: str = "") -> Any:
        out: dict[str, Any] = {
            "demo": self.demo, "configured": self.path.exists(), "signals": SIGNAL_LABELS,
            "job": {"phase": self.job["phase"], **coded("detail", self.job["detail"])},
            "wafs": wizard.WAFS, "siems": wizard.SIEMS, "claude_model": wizard.CLAUDE_MODEL,
            "log_sources": capabilities.public(), "siem_types": list(capabilities.SIEM_TYPES),
            "api_sources": wizard.API_SOURCES, "providers": wizard.PROVIDERS_OFFERED,
        }  # fmt: skip
        if not self.path.exists():
            return out
        cfg, env = self._config()
        c = Core(cfg, env)
        try:
            now = int(time.time())
            out["services"] = []
            for s in cfg.services.values():
                done_seconds = c.db.analyzed_seconds(s.name, now - s.baseline_days * DAY, now, s.window_minutes)
                out["services"].append({
                    "name": s.name, "domain": s.domain or s.name, "waf": wizard.WAFS[s.waf]["name"], "source": s.source["type"],
                    "history": min(100, round(100 * done_seconds / (s.baseline_days * DAY))),
                    "warnings": [item(x) for x in s.limits] + ([item(msg("no_records"))] if c.db.read_nothing(s.name) else []),
                    "last_seen": c.db.last_window(s.name), "window_minutes": s.window_minutes,
                    "windows": c.db.last_decisions(s.name, 48), "can_apply": c.can_apply(s.name),
                })  # fmt: skip
            out["model"] = _describe(cfg)
            out["proposals"] = []
            for p in c.db.proposals()[:100]:
                s_p, brief = cfg.services.get(p["service"]), brief_for(p, c.language_of(""), language)
                rule, not_compiled = None, []
                try:
                    if p["service"] in cfg.services and p["status"] != EXPIRED:
                        rule = c.compile_rule(p)
                except OAWError as e:  # for example, a condition that this WAF no longer expresses
                    not_compiled = [item(public_message(e))]
                held = _held(c, p)
                out["proposals"].append({
                    **{k: p[k] for k in ("id", "service", "window_start", "times", "decision", "data", "status", "expires", "priority")},
                    "domain": (s_p.domain if s_p else "") or p["service"], "neutral_rule": str(p["rule"]) if p["rule"] else "", "applied": bool(p["applied"]),
                    "rule": rule.body if rule else "", "action": rule.action if rule else "",
                    "warnings": [item(w) for w in rule.warnings] if rule else not_compiled, "can_apply": c.can_apply(p["service"]) and not held,
                    **coded("held", held), "history_days": (p["data"].get("facts") or {}).get("history_days"),
                    "history": [{**x, **_event_reason(x)} for x in c.db.audit(p["id"])],
                    "manual": bool((p["applied"] or {}).get("manual")),
                    "deploy_to": c.deploy_to(p), "brief": brief, "headline": brief["headline"], "panel": panel_of(p),
                    "rule_summary": rule_summary(p["rule"]),
                    # a rule that reaches a shared egress network is approved only with its confirmation
                    "shared_network": choices.shared_network(p) if p["status"] == PENDING else None,
                })  # fmt: skip
        finally:
            c.db.close()
        return out


def _describe(cfg: Config) -> dict[str, Any]:
    """Which models read the alerts; the page puts it into words."""
    agents = {
        role: {**a, "provider": cfg.models[a["connection"]]["provider"]} if a else None
        for role, a in cfg.agents.items()
    }
    used = [a["model"] for a in agents.values() if a]
    return {"agents": agents, "name": ", ".join(dict.fromkeys(used))}


def _held(c: Core, p: dict[str, Any]) -> str:
    """Why the rule cannot be created yet although the service allows it: it waits for the review panel, or the
    panel advises against it or gave no opinion, and another person has to approve it first."""
    if not c.can_apply(p["service"]) or p["applied"]:
        return ""
    if is_running(p):
        return msg("panel_still_running")
    return c.why_second_person(p) if p["status"] == PENDING and c.needs_second_person(p) else ""


class Handler(web.Handler):
    server: PanelServer
    protocol_version = "HTTP/1.0"  # one connection per request: the panel is for one person

    def _reject_host(self) -> None:
        self._send(403, "{}")

    def _inside(self) -> bool:
        return hmac.compare_digest(self._cookie("oaw").encode(), self.server.panel.session.encode())

    def dispatch(self, method: str, url_path: str, query: str, body: bytes) -> None:
        panel = self.server.panel
        if method != "GET":
            return self._change(url_path, body)
        given = url_path == "/" and hmac.compare_digest(query.encode(), f"key={panel.key}".encode())
        if given and (not panel.key_used or self._inside()):  # an address left in a history opens nothing
            panel.key_used = True
            cookie = f"oaw={panel.session}; HttpOnly; SameSite=Strict; Path=/"
            return self._send(303, "", hdr={"Location": "/", "Set-Cookie": cookie})
        if not self._inside():
            return self._send(403, "Open the full address that Open Autonomous WAF wrote in the console.", "text/plain")
        if url_path == "/api/status":
            return self._respond_with(lambda: panel.status(self._language()))
        if url_path == "/api/templates":
            return self._respond_with(queries.templates)
        if url_path != "/":
            return self._send(404, "{}")
        self._send_page(self.server.page)

    def _change(self, url_path: str, body: bytes) -> None:
        # the own header forces a preflight request that another site cannot pass
        if self.command != "POST" or not self._inside() or self.headers.get("X-OAW") != "1":
            return self._send(403, "{}")
        action = self.server.actions.get(url_path)
        if action is None:
            return self._send(404, "{}")
        data = web.read_json(body or b"{}")
        if data is None:
            return self._send(400, json.dumps(error_body(msg("unreadable_request"))))
        self._respond_with(lambda: action(data))

    def _respond_with(self, f: Callable[[], Any]) -> None:
        try:
            self._send(200, json.dumps(f(), ensure_ascii=False))
        except OAWError as e:
            self._error(422, public_message(e))
        except (KeyError, TypeError, ValueError, AttributeError):
            log.exception("invalid request to the panel")
            self._error(400, msg("data_missing_or_invalid"))


class PanelServer(web.Server):
    def __init__(self, panel: Panel, port: int):
        super().__init__(("127.0.0.1", port), Handler)
        self.panel = panel
        self.allowed = frozenset(f"{n}:{self.server_address[1]}" for n in ("127.0.0.1", "localhost"))
        self.page = page("panel")
        self.actions: dict[str, Callable[[dict[str, Any]], Any]] = {
            "/api/zones": panel.zones, "/api/models": panel.models, "/api/test": panel.test_run,
            "/api/save": panel.save, "/api/decide": panel.decide, "/api/review": panel.review,
        }  # fmt: skip


def create_server(panel: Panel, port: int) -> PanelServer:
    return PanelServer(panel, port)


def serve(path: Path, port: int, *, demo: bool = False, open_browser: bool = True) -> int:
    with tempfile.TemporaryDirectory() as d:
        panel = Panel(Path(d) / "oaw.toml" if demo else path, demo=demo)
        try:
            server = create_server(panel, port)
        except OSError as e:
            raise OAWError(f"cannot open port {port}: {e.strerror}. Try --port") from e
        url = f"http://127.0.0.1:{server.server_address[1]}/?key={panel.key}"
        print(
            f"\nOpen Autonomous WAF panel{' (demo, simulated data)' if demo else ''}:\n\n  {url}\n\nCtrl+C to stop.\n",
            flush=True,
        )
        if open_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            panel._stop.set()
            panel._wake.set()
            server.server_close()
    return 0
