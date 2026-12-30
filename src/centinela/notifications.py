"""Notifications to console, Teams, Slack or a signed webhook."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping
from typing import Any, Protocol
from urllib.parse import urlsplit

from centinela.compilers import CompiledRule
from centinela.deploy import lines as deploy_lines
from centinela.errors import ConfigError
from centinela.http import Client, Network, check_destination, validate_url
from centinela.messages import msg

SIGNAL_LABELS = {
    "errors": "many 4xx errors",
    "many_paths": "an almost different path on every request",
    "probing": "probing for paths that do not exist",
    "sensitive_path": "hammering a sensitive path",
    "no_static_assets": "clients that do not load static assets",
}


def _pct(x: float, dec: int = 1) -> str:
    return f"{100 * x:.{dec}f}%"


def redact(p: Mapping[str, Any], rule: CompiledRule | None) -> tuple[str, list[str], str]:
    """Title, lines of text and rule to copy. Does not depend on the LLM."""
    d = p["data"]
    if p["status"] == "expired":
        return (
            f"[{p['service']}] Rule {p['id']} expired",
            [f"The term of {p['rule']} is over.", "Remove it from the WAF if it is not removed automatically."],
            "",
        )
    if p["decision"] == "window_not_analyzed":
        cause = d.get("cause") or ("unreadable" if d.get("reason_code") == "window_unreadable" else "volume")
        what = "possible volumetric attack" if cause == "volume" else "the records could not be read"
        return f"[{p['service']}] Window not analyzed: {what} ({p['id']})", [f"{d['reason']}."], ""
    lines = [
        f"{c} was not used to decide: history was grouped with a different configuration. Reload it."
        for c in d.get("ignored", ())
    ] + [
        f"{s['field']} {s['value']}: from {_pct(s['before'], 2)} to {_pct(s['now'])} of traffic"
        for s in d["shifts"][:5]
    ]
    active_rules = [SIGNAL_LABELS[k] for k, v in d["signals"].items() if v]
    if active_rules:
        lines.append("Behavior: " + ", ".join(active_rules) + ".")
    if p["decision"] == "volume_alert":
        title = f"[{p['service']}] Unusual volume ({p['id']})"
        return (
            title,
            [f"{d['reason'][0].upper()}{d['reason'][1:]}.", "Centinela does not propose a rule for volume."],
            "",
        )
    if v := d.get("volume"):
        where = f" on {v['path']}" if v["path"] else ""
        what = "failures" if v["type"] == "errors" else "requests"
        lines.append(f"Volume{where}: {v['now']} {what} against the usual {v['median']} at this hour.")
    for actor in d.get("actors", ()):
        lines.append(f"Known actor present: {actor['note']} ({actor['requests']} requests).")
    m = d["measurements"]
    if m.get("mitigated"):
        lines.append(f"The WAF had already stopped {m['mitigated']} requests, which were not counted.")
    if "requests" in m:
        who_list = f" from {m['clients']} clients" if m.get("clients") else ""
        lines.append(f"{m['requests']} requests{who_list}, {_pct(m['pct_4xx'] / 100)} with a 4xx error.")
    if d.get("explanation"):
        lines += [f"{who}: {what}" for who, what in d.get("debate") or ()]
        lines.append(f"According to the model ({d['verdict']}): {d['explanation']}")
    if rule:
        lines.append(
            f"Proposed rule: {p['rule']}. It covers {_pct(d['coverage'], 0)} of the excess and would have touched at most "
            f"{_pct(d['collateral_upper'], 3)} of history."
        )
        lines += rule.warnings
        if rule_set := d.get("rule_set"):
            lines.append(
                f"It is one of {rule_set['rules']} rules for the same attack: none is enough alone, together they cover "
                f"{_pct(rule_set['coverage'], 0)}."
            )
        lines.append(f"To decide: centinela approve {p['id']} or centinela reject {p['id']}")
        what = "Reminder, still pending" if p.get("reminders") else "Possible attack, rule proposed"
        return f"[{p['service']}] {what} ({p['id']})", lines, rule.body
    lines.append(f"No rule: {d['reason']}.")
    what = "Reminder, still pending" if p.get("reminders") else "Possible attack, no safe rule"
    return f"[{p['service']}] {what} ({p['id']})", lines, ""


def _no_paths(data: Mapping[str, Any]) -> dict[str, Any]:
    """Sample paths stay inside Centinela: they do not leave through a notification channel."""
    context = {k: v for k, v in (data.get("context") or {}).items() if k != "sample_paths"}
    return {**data, **({"context": context} if context else {})}


def _deploy_text(p: Mapping[str, Any]) -> list[str]:
    """Nothing to say when no block came with the proposal."""
    return deploy_lines(p["deploy_to"]) if p.get("deploy_to") else []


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
        title, lines, status_code = redact(p, rule)
        deploy = _deploy_text(p)
        text = [
            "",
            title,
            "=" * len(title),
            *lines,
            *(["", *deploy] if deploy else []),
            *(["", status_code] if status_code else []),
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
        title, lines, status_code = redact(p, rule)
        if self.kind == "slack":
            blocks: list[dict[str, Any]] = [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "plain_text", "text": "\n".join(lines)[:3000]}},
            ]
            if deploy := _deploy_text(p):  # its own section: a long alert must not cut it off
                blocks.append({"type": "section", "text": {"type": "plain_text", "text": "\n".join(deploy)[:3000]}})
            if status_code:
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"```{status_code[:2900]}```"}})
            return {"text": title, "blocks": blocks}
        if self.kind == "teams":
            body: list[dict[str, Any]] = [
                {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title},
                # Teams renders Markdown in a TextBlock, and these lines carry text that people typed
                *({"type": "TextBlock", "wrap": True, "text": _plain(x)} for x in [*lines, *_deploy_text(p)]),
            ]
            if status_code:
                body.append({"type": "TextBlock", "wrap": True, "fontType": "Monospace",
                               "text": status_code.replace("\n", "\n\n")})  # fmt: skip
            card = {
                "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": body,
            }  # fmt: skip
            return {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}  # fmt: skip
        return {
            "id": p["id"], "service": p["service"], "status": p["status"], "decision": p["decision"],
            "window_start": p["window_start"], "title": title, "detail": lines,
            "neutral_rule": p["rule"].as_dict() if p["rule"] else None,
            "waf": rule.waf if rule else None, "action": rule.action if rule else None, "rule": status_code or None,
            "data": _no_paths(p["data"]), "deploy_to": p.get("deploy_to"),
        }  # fmt: skip

    def send(self, p: Mapping[str, Any], rule: CompiledRule | None) -> None:
        self.publish(self._body(p, rule))

    def notice(self, title: str, lines: list[str]) -> None:
        text = "\n".join(lines)[:3000]
        if self.kind == "slack":
            body: dict[str, Any] = {"text": title, "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "plain_text", "text": text}},
            ]}  # fmt: skip
        elif self.kind == "teams":
            card = {
                "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": [
                    {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": _plain(title)},
                    *({"type": "TextBlock", "wrap": True, "text": _plain(x)} for x in lines),
                ],
            }  # fmt: skip
            body = {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}  # fmt: skip
        else:
            body = {"type": "notice", "title": title, "detail": lines}
        self.publish(body)

    def publish(self, body: dict[str, Any]) -> None:
        """Sends a JSON object, signed if the channel has a key."""
        hdr = {}
        if self.key:
            mark = str(int(time.time()))
            message = mark.encode() + b"." + json.dumps(body, ensure_ascii=False).encode()
            hdr = {
                "X-Centinela-Date": mark,
                "X-Centinela-Signature": "sha256=" + hmac.new(self.key, message, hashlib.sha256).hexdigest(),
            }
        self.http.send(self.path, body, hdr)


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
