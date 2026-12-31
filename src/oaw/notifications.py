"""Notifications to console, Teams, Slack or a signed webhook."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping
from functools import partial
from typing import Any, Protocol
from urllib.parse import urlsplit

from oaw.brief import brief_of
from oaw.brief import lines as brief_lines
from oaw.deploy import lines as deploy_lines
from oaw.errors import ConfigError
from oaw.http import Client, Network, check_destination, validate_url
from oaw.i18n import server_text, text
from oaw.messages import item, msg
from oaw.review import panel_of
from oaw.waf import CompiledRule

SIGNAL_LABELS = {
    "errors": "many 4xx errors",
    "many_paths": "nearly every request hits a different path",
    "probing": "probing for paths that do not exist",
    "sensitive_path": "hammering a sensitive path",
    "no_static_assets": "visitors that do not load static assets",
}


PRODUCT = "Open Autonomous WAF"
# Version of the generic webhook body, frozen in docs/webhook.md and docs/webhook.schema.json. Adding a field keeps
# the number; removing one, or changing its type or meaning, takes a new one.
WEBHOOK_SCHEMA = 1
EVENTS = ("alert.created", "alert.reminder", "alert.expired", "rule.expired", "rule.withdrawal_due", "notice")
_SLACK_SIGNATURE = {"type": "context", "elements": [{"type": "plain_text", "text": PRODUCT}]}
_TEAMS_SIGNATURE = {"type": "TextBlock", "size": "Small", "isSubtle": True, "wrap": True, "text": PRODUCT}


def _pct(x: float, dec: int = 1) -> str:
    return f"{100 * x:.{dec}f}%"


def compose(p: Mapping[str, Any], rule: CompiledRule | None) -> tuple[str, list[str], str]:
    """Title, lines of text and rule to copy, in the language of the client. Does not depend on the LLM.

    ``p`` may carry ``language`` and, in SOC mode, ``link``: the address of the alert in the console.
    """
    d, lang = p["data"], str(p.get("language", "en"))
    t = partial(text, lang)
    link = [t("link", url=p["link"])] if p.get("link") else []
    reason = server_text(lang, d.get("reason_code", ""), d.get("reason_params"), d.get("reason", ""))
    head = f"[{p['service']}]"
    if p.get("withdraw_due"):
        lines = [t("withdraw", rule=p["rule"]), *link]
        return f"{head} {t('title_withdraw')} ({p['id']})", lines, ""
    if p["status"] == "expired":
        lines = [t("expired_over", rule=p["rule"]), t("expired_remove"), *link]
        return f"{head} {t('expired_title', id=p['id'])}", lines, ""
    if p["decision"] == "window_not_analyzed":
        cause = d.get("cause") or ("unreadable" if d.get("reason_code") == "window_unreadable" else "volume")
        what = t("volume_cause" if cause == "volume" else "unreadable_cause")
        return f"{head} {t('not_analyzed', what=what, id=p['id'])}", [f"{reason}.", *link], ""
    lines = [*brief_lines(brief_of(p, lang)), *_panel_lines(p, lang)]
    lines += [t("ignored", field=c) for c in d.get("ignored", ())]
    if p["decision"] == "volume_alert":
        return f"{head} {t('volume_title', id=p['id'])}", lines + link, ""
    for actor in d.get("actors", ()):
        lines.append(t("actor", note=actor["note"], n=actor["requests"]))
    if mitigated := d["measurements"].get("mitigated"):
        lines.append(t("mitigated", n=mitigated))
    kind = "title_reminder" if p.get("reminders") else "title_rule" if rule else "title_no_rule"
    title = f"{head} {t(kind)} ({p['id']})"
    if rule:
        lines.append(t("proposed", rule=p["rule"]))
        lines += [server_text(lang, x["code"], x["params"], x["message"]) for x in map(item, rule.warnings)]
        if rule_set := d.get("rule_set"):
            lines.append(t("rule_set", n=rule_set["rules"], pct=_pct(rule_set["coverage"], 0)))
        if not p.get("no_hint"):  # "oaw demo" keeps nothing: there would be nothing to decide on
            lines += link or [t("decide_console") if p.get("console") else t("decide_cli", id=p["id"])]
        return title, lines, rule.body
    return title, lines + link, ""


def event_of(p: Mapping[str, Any]) -> str:
    """Which moment of an alert the message tells, for a program to route on. Same order as ``compose``."""
    if p.get("withdraw_due"):
        return "rule.withdrawal_due"
    if p["status"] == "expired":
        # an alert nobody decided on also ends as expired: it never had a rule in force, and says so
        return "rule.expired" if p.get("expires") else "alert.expired"
    return "alert.reminder" if p.get("reminders") else "alert.created"


def _panel_lines(p: Mapping[str, Any], lang: str) -> list[str]:
    """What the review panel concluded, in a line, and whether it advises against the rule."""
    panel = panel_of(p)
    if not panel or panel["state"] != "done" or not panel["derivation"]:
        return []

    def tr(x: Mapping[str, Any]) -> str:
        return server_text(lang, x["code"], x["params"], x["message"])

    out = [text(lang, "panel_line", what="; ".join(tr(x) for x in panel["derivation"]))]
    if panel["advises_against"]:
        out.append(text(lang, "panel_against", why="; ".join(tr(x) for x in panel["advice"])))
    return out


def _no_paths(data: Mapping[str, Any]) -> dict[str, Any]:
    """Sample paths stay inside OAW: they do not leave through a notification channel."""
    context = {k: v for k, v in (data.get("context") or {}).items() if k != "sample_paths"}
    return {**data, **({"context": context} if context else {})}


def _deploy_text(p: Mapping[str, Any]) -> list[str]:
    """Nothing to say when no block came with the proposal."""
    return deploy_lines(p["deploy_to"], str(p.get("language", "en"))) if p.get("deploy_to") else []


class Channel(Protocol):
    def send(self, p: Mapping[str, Any], rule: CompiledRule | None) -> None: ...

    def notice(self, title: str, lines: list[str]) -> None:
        """A message about the server itself, not about a proposal."""
        ...


def _plain(text: str) -> str:
    """What a person typed must not turn into links or formatting in the channel."""
    return re.sub(r"([\\`*_\[\]()<>~#|])", r"\\\1", text)


class ConsoleChannel:
    def notice(self, title: str, lines: list[str]) -> None:
        print("\n".join(["", title, "=" * len(title), *lines]), flush=True)

    def send(self, p: Mapping[str, Any], rule: CompiledRule | None) -> None:
        title, lines, rule_text = compose(p, rule)
        deploy = _deploy_text(p)
        text = [
            "",
            title,
            "=" * len(title),
            *lines,
            *(["", *deploy] if deploy else []),
            *(["", rule_text] if rule_text else []),
        ]
        print("\n".join(text), flush=True)


class Remote:
    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        self.kind = cfg["type"]
        url = env.get(str(cfg.get("url_env", "")), "")
        if not url:
            text = f"the {self.kind} notification is missing url_env or that environment variable is empty"
            raise ConfigError(text, public=msg("channel_address_missing", kind=self.kind))
        self.key = b""
        if cfg.get("signature_env"):
            self.key = env.get(str(cfg["signature_env"]), "").encode()
            if not self.key:
                public = msg("channel_signing_key_missing")
                raise ConfigError(f"missing environment variable {cfg['signature_env']}", public=public)
        validate_url(url, bool(cfg.get("allow_http")), query=True)
        check_destination(url, network)
        p = urlsplit(url)
        self.path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        # short timeout and a single attempt: retries belong to the next pass
        self.http = Client(
            f"{p.scheme}://{p.netloc}", ca=cfg.get("ca"), allow_http=bool(cfg.get("allow_http")), wait=10,
            attempts=1, network=network, name=f"the {self.kind} channel",
        )  # fmt: skip

    def _body(self, p: Mapping[str, Any], rule: CompiledRule | None) -> dict[str, Any]:
        title, lines, rule_text = compose(p, rule)
        if self.kind == "slack":
            blocks: list[dict[str, Any]] = [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "plain_text", "text": "\n".join(lines)[:3000]}},
            ]
            if deploy := _deploy_text(p):  # its own section: a long alert must not cut it off
                blocks.append({"type": "section", "text": {"type": "plain_text", "text": "\n".join(deploy)[:3000]}})
            if rule_text:
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"```{rule_text[:2900]}```"}})
            return {"text": title, "blocks": [*blocks, _SLACK_SIGNATURE]}
        if self.kind == "teams":
            body: list[dict[str, Any]] = [
                {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title},
                # Teams renders Markdown in a TextBlock, and these lines carry text that people typed
                *({"type": "TextBlock", "wrap": True, "text": _plain(x)} for x in [*lines, *_deploy_text(p)]),
            ]
            if rule_text:
                body.append({"type": "TextBlock", "wrap": True, "fontType": "Monospace",
                               "text": rule_text.replace("\n", "\n\n")})  # fmt: skip
            body.append(_TEAMS_SIGNATURE)
            card = {
                "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": body,
            }  # fmt: skip
            return {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}  # fmt: skip
        return {
            "schema": WEBHOOK_SCHEMA, "event": event_of(p),
            "id": p["id"], "tenant": p.get("tenant", "local"), "service": p["service"], "status": p["status"],
            "decision": p["decision"], "priority": p.get("priority", 2), "window_start": p["window_start"],
            "expires": p.get("expires"), "title": title, "detail": lines,
            "neutral_rule": p["rule"].as_dict() if p["rule"] else None,
            "waf": rule.waf if rule else None, "action": rule.action if rule else None, "rule": rule_text or None,
            "data": _no_paths(p["data"]), "brief": brief_of(p, str(p.get("language", "en"))), "panel": panel_of(p),
            "deploy_to": p.get("deploy_to"), "link": p.get("link"),
        }  # fmt: skip

    def send(self, p: Mapping[str, Any], rule: CompiledRule | None) -> None:
        self.publish(self._body(p, rule))

    def notice(self, title: str, lines: list[str]) -> None:
        text = "\n".join(lines)[:3000]
        if self.kind == "slack":
            body: dict[str, Any] = {"text": title, "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "plain_text", "text": text}},
                _SLACK_SIGNATURE,
            ]}  # fmt: skip
        elif self.kind == "teams":
            card = {
                "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": [
                    {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": _plain(title)},
                    *({"type": "TextBlock", "wrap": True, "text": _plain(x)} for x in lines),
                    _TEAMS_SIGNATURE,
                ],
            }  # fmt: skip
            body = {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}  # fmt: skip
        else:
            body = {"schema": WEBHOOK_SCHEMA, "event": "notice", "type": "notice", "title": title, "detail": lines}
        self.publish(body)

    def publish(self, body: dict[str, Any]) -> None:
        """Sends a JSON object, signed if the channel has a key."""
        hdr = {}
        raw = json.dumps(body, ensure_ascii=False).encode()  # written once: what is signed is what is sent
        if self.key:
            mark = str(int(time.time()))
            hdr = {
                "X-OAW-Date": mark,
                "X-OAW-Signature": "sha256="
                + hmac.new(self.key, mark.encode() + b"." + raw, hashlib.sha256).hexdigest(),
            }
        self.http.send(self.path, raw, hdr)


def create_channels(
    cfgs: list[dict[str, Any]], env: Mapping[str, str], network: Network | None = None
) -> list[Channel]:
    channels: list[Channel] = []
    for c in cfgs or [{"type": "console"}]:
        if c.get("type") == "console":
            channels.append(ConsoleChannel())
        elif c.get("type") in ("teams", "slack", "webhook"):
            channels.append(Remote(c, env, network))
        else:
            raise ConfigError(f"unknown notification type: {c.get('type')}. Options: console, teams, slack, webhook")
    return channels
