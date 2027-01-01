"""Notifications to console, Teams, Slack, email or a signed webhook."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from collections.abc import Mapping
from datetime import UTC, datetime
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
# What a channel receives when it does not say: exactly what every channel received before there was a choice, so an
# installation that upgrades sends what it sent.
DEFAULT_EVENTS = ("alert.created", "alert.reminder", "alert.expired", "rule.expired", "rule.withdrawal_due", "notice")
# What happens to an alert after it was told. Nobody gets them without asking: they come from the outbox of the store.
LIFECYCLE_EVENTS = ("alert.reviewed", "alert.approved", "alert.closed", "rule.applied", "rule.withdrawn")
EVENTS = (*DEFAULT_EVENTS, *LIFECYCLE_EVENTS)
CHANNEL_TYPES = ("console", "teams", "slack", "webhook", "email")
# the keys of a channel that name a variable holding a secret
CHANNEL_SECRETS = ("url_env", "signature_env", "auth_env", "password_env")
_COMMON_KEYS = {"type", "events"}
_REMOTE_KEYS = _COMMON_KEYS | {"url_env", "signature_env", "ca", "allow_http"}
CHANNEL_KEYS: dict[str, set[str]] = {
    # the console takes, and ignores, what a file could already give it
    "console": _REMOTE_KEYS, "teams": _REMOTE_KEYS, "slack": _REMOTE_KEYS,
    "webhook": _REMOTE_KEYS | {"auth_header", "auth_user", "auth_env"},
    "email": _COMMON_KEYS | {"host", "port", "tls", "allow_plain", "user", "password_env", "from", "to", "ca"}
    | {"name", "cc", "bcc", "reply_to", "from_name", "subject", "body", "html"},
}  # fmt: skip
# The header a receiver can ask for when it cannot verify the signature. Only names made to carry a credential: never
# one that routes or frames the request (Host, Content-Length, Transfer-Encoding...), that a proxy trusts
# (X-Forwarded-For, X-Real-IP, X-HTTP-Method-Override...) or that is ours (X-OAW-...).
_AUTH_HEADER = re.compile(r"Authorization|Api-Key|X-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*", re.I)
_AUTH_HEADER_REFUSED = (
    "x-oaw-", "x-forwarded", "x-real-ip", "x-client-ip", "x-cluster-client-ip", "x-original-", "x-rewrite-",
    "x-http-method", "x-method-override", "x-host", "x-scheme", "x-proto", "x-envoy-", "x-amz-", "x-goog-", "x-ms-",
    "x-accel-", "x-sendfile",
)  # fmt: skip
MAX_AUTH_VALUE = 4096
_SLACK_SIGNATURE = {"type": "context", "elements": [{"type": "plain_text", "text": PRODUCT}]}
_TEAMS_SIGNATURE = {"type": "TextBlock", "size": "Small", "isSubtle": True, "wrap": True, "text": PRODUCT}


def subscription(cfg: Mapping[str, Any]) -> frozenset[str]:
    """The events a channel wants. Without ``events``, what every channel got before it could choose."""
    return frozenset(cfg["events"]) if "events" in cfg else frozenset(DEFAULT_EVENTS)


def delivery_id(*parts: object) -> str:
    """Identifies one event on one channel: the same on every retry, so a receiver can tell a repeat from news."""
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:32]


def auth_header_name(name: object) -> str:
    """The header as it will be sent, or ``ConfigError`` if it is not one meant for a credential."""
    text = name if isinstance(name, str) else ""
    low = text.lower()
    if not _AUTH_HEADER.fullmatch(text) or len(text) > 64 or low.startswith(_AUTH_HEADER_REFUSED):
        raise ConfigError(
            "notifications.auth_header: Authorization, Api-Key or a name starting with X-",
            public=msg("channel_auth_header_not_valid"),
        )
    return "Authorization" if low == "authorization" else text


def _printable(text: str, *, ascii_only: bool) -> bool:
    return bool(text) and text.isprintable() and (text.isascii() or not ascii_only)


def check_channel(cfg: Any, where: str = "notifications") -> dict[str, Any]:
    """The shape of a channel, whether it comes from a file or from the console. Opens nothing and reads no secret."""
    if not isinstance(cfg, Mapping) or cfg.get("type") not in CHANNEL_TYPES:
        raise ConfigError(f"{where}.type: options: {', '.join(CHANNEL_TYPES)}", public=msg("channel_type_not_valid"))
    a, kind = dict(cfg), str(cfg["type"])
    if unknown := set(a) - CHANNEL_KEYS[kind]:
        raise ConfigError(f"{where}: unknown keys for {kind}: {', '.join(sorted(map(str, unknown)))}")
    if "events" in a:
        events = a["events"]
        if (
            not isinstance(events, list)
            or not events
            or not all(isinstance(x, str) for x in events)
            or len(set(events)) != len(events)
            or set(events) - set(EVENTS)
        ):
            raise ConfigError(
                f"{where}.events: a list without repeats of: {', '.join(EVENTS)}",
                public=msg("channel_events_not_valid"),
            )
    for k in ("allow_http", "allow_plain"):
        if k in a and not isinstance(a[k], bool):
            raise ConfigError(f"{where}.{k}: true or false")
    if kind == "webhook" and any(k in a for k in ("auth_header", "auth_user", "auth_env")):
        if not a.get("auth_env"):
            raise ConfigError(
                f"{where}: auth_header and auth_user need auth_env", public=msg("channel_auth_secret_missing")
            )
        user = a.get("auth_user")
        if user is not None:  # Basic: the header can only be Authorization, and a colon would end the name early
            if not (
                isinstance(user, str) and _printable(user, ascii_only=True) and ":" not in user and len(user) <= 128
            ):
                raise ConfigError(f"{where}.auth_user: not valid", public=msg("channel_auth_user_not_valid"))
            if auth_header_name(a.get("auth_header", "Authorization")) != "Authorization":
                raise ConfigError(
                    f"{where}: auth_user is Basic authentication, which goes in Authorization",
                    public=msg("channel_auth_basic_header"),
                )
            a.pop("auth_header", None)
        else:
            a["auth_header"] = auth_header_name(a.get("auth_header"))
    if kind == "email":
        from oaw.mail import check_email

        a = check_email(a, where)
    return a


def _pct(x: float, dec: int = 1) -> str:
    return f"{100 * x:.{dec}f}%"


def compose(p: Mapping[str, Any], rule: CompiledRule | None) -> tuple[str, list[str], str]:
    """Title, lines of text and rule to copy, in the language of the client. Does not depend on the LLM.

    ``p`` may carry ``language`` and, in SOC mode, ``link``: the address of the alert in the console.
    """
    d, lang = p["data"], str(p.get("language", "en"))
    t = partial(text, lang)
    if p.get("event"):
        return _lifecycle(p, lang, rule)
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


def _lifecycle(p: Mapping[str, Any], lang: str, rule: CompiledRule | None) -> tuple[str, list[str], str]:
    """What happened to an alert after it was told. Never who did it: names of people stay in the console. The rule
    as text only when whoever sends compiled it: while it is, or is about to be, in force."""
    t, event, more = partial(text, lang), str(p["event"]), p.get("event_data") or {}
    seen = [t("link_seen", url=p["link"])] if p.get("link") else []
    title, body = f"[{p['service']}] {t('title_' + event.replace('.', '_'))} ({p['id']})", rule.body if rule else ""
    if event == "alert.reviewed":
        return title, [*_panel_lines(p, lang), *seen], body
    if event == "alert.closed":
        return title, [t("closed_" + str(more.get("how", "rejected"))), *seen], ""
    if event == "alert.approved":
        until = datetime.fromtimestamp(p["expires"], UTC).strftime("%Y-%m-%d %H:%M UTC") if p.get("expires") else "?"
        return title, [t("approved_until", rule=p["rule"], until=until), *seen], body
    who = "person" if more.get("by") == "person" else "oaw"
    return title, [t(f"{event.replace('.', '_')}_{who}", rule=p["rule"]), *seen], body


def event_of(p: Mapping[str, Any]) -> str:
    """Which moment of an alert the message tells, for a program to route on. Same order as ``compose``."""
    if p.get("event"):
        return str(p["event"])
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

    def notice(self, title: str, lines: list[str], delivery: str = "") -> None:
        """A message about the server itself, not about a proposal."""
        ...


def _plain(text: str) -> str:
    """What a person typed must not turn into links or formatting in the channel."""
    return re.sub(r"([\\`*_\[\]()<>~#|])", r"\\\1", text)


class ConsoleChannel:
    def notice(self, title: str, lines: list[str], delivery: str = "") -> None:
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
        self.key, self.last_status = b"", 0
        if cfg.get("signature_env"):
            self.key = env.get(str(cfg["signature_env"]), "").encode()
            if not self.key:
                public = msg("channel_signing_key_missing")
                raise ConfigError(f"missing environment variable {cfg['signature_env']}", public=public)
        self.auth = _auth_of(cfg, env) if self.kind == "webhook" else None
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
        more = p.get("event_data") or {}
        return {
            "schema": WEBHOOK_SCHEMA, "event": event_of(p), "delivery": p.get("delivery") or secrets.token_hex(16),
            "how": more.get("how"), "by": more.get("by"),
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

    def notice(self, title: str, lines: list[str], delivery: str = "") -> None:
        text = "\n".join(lines)[:3000]
        delivery = delivery or secrets.token_hex(16)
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
            body = {"schema": WEBHOOK_SCHEMA, "event": "notice", "delivery": delivery, "type": "notice",
                    "title": title, "detail": lines}  # fmt: skip
        self.publish(body)

    def publish(self, body: dict[str, Any]) -> None:
        """Sends a JSON object, signed if the channel has a key. Its ``delivery`` also goes as a header, for a
        receiver that wants to drop a repeat before reading the body."""
        hdr = {}
        raw = json.dumps(body, ensure_ascii=False).encode()  # written once: what is signed is what is sent
        if self.key:
            mark = str(int(time.time()))
            hdr = {
                "X-OAW-Date": mark,
                "X-OAW-Signature": "sha256="
                + hmac.new(self.key, mark.encode() + b"." + raw, hashlib.sha256).hexdigest(),
            }
        if isinstance(delivery := body.get("delivery"), str) and delivery:
            hdr["X-OAW-Delivery"] = delivery
        if self.auth:
            hdr[self.auth[0]] = self.auth[1]
        self.last_status = self.http.send(self.path, raw, hdr)


def _auth_of(cfg: Mapping[str, Any], env: Mapping[str, str]) -> tuple[str, str] | None:
    """Header and value a webhook authenticates with, besides or instead of the signature. The value is a secret: it
    is in no message, no log line and no error raised from here."""
    if not cfg.get("auth_env"):
        return None
    secret = env.get(str(cfg["auth_env"]), "")
    if not secret:
        raise ConfigError(f"missing environment variable {cfg['auth_env']}", public=msg("channel_auth_secret_missing"))
    if cfg.get("auth_user") is not None:
        if len(secret) > MAX_AUTH_VALUE or not _printable(secret, ascii_only=False):
            raise ConfigError(
                "the webhook authentication secret is not valid", public=msg("channel_auth_value_not_valid")
            )
        return "Authorization", "Basic " + base64.b64encode(f"{cfg['auth_user']}:{secret}".encode()).decode()
    # sent as it is: a line break would start another header, and http.client only takes what fits in Latin-1
    if len(secret) > MAX_AUTH_VALUE or not _printable(secret, ascii_only=True):
        raise ConfigError("the webhook authentication secret is not valid", public=msg("channel_auth_value_not_valid"))
    return auth_header_name(cfg.get("auth_header")), secret


MailServer = tuple[Mapping[str, Any], "Network | None"]  # its settings, and the rule for where it may be


def create_channels(
    cfgs: list[dict[str, Any]], env: Mapping[str, str], network: Network | None = None, mail: MailServer | None = None
) -> list[Channel]:
    channels: list[Channel] = []
    for c in cfgs or [{"type": "console"}]:
        if c.get("type") == "console":
            channels.append(ConsoleChannel())
        elif c.get("type") in ("teams", "slack", "webhook"):
            channels.append(Remote(c, env, network))
        elif c.get("type") == "email":
            from oaw.mail import EmailChannel, with_server

            if mail and mail[0] and "host" not in c:  # who wrote the address says where it may point
                channels.append(EmailChannel(with_server(c, mail[0]), env, mail[1]))
            else:
                channels.append(EmailChannel(c, env, network))
        else:
            raise ConfigError(f"unknown notification type: {c.get('type')}. Options: {', '.join(CHANNEL_TYPES)}")
    return channels


def send_test(
    cfg: Mapping[str, Any],
    env: Mapping[str, str],
    network: Network | None,
    title: str,
    text: str,
    client: str = "",
    mail: MailServer | None = None,
) -> tuple[str, int]:
    """A notice that says it is a test, to one channel, now. Returns its delivery identifier and the status the
    receiver answered. Raises what a real delivery would: nothing is stored, retried or counted as a failure."""
    delivery = delivery_id("test", secrets.token_hex(16))
    channel = create_channels([dict(cfg)], env, network, mail)[0]
    if hasattr(channel, "test"):  # a channel with templates shows them, filled with made-up values
        channel.test(client or "Example", title, text, delivery)
    else:
        channel.notice(title, [text], delivery)
    return delivery, int(getattr(channel, "last_status", 0))


def channel_key(scope: str, cfg: Mapping[str, Any]) -> str:
    """Identifies a channel across restarts, to know what it has already received."""
    if cfg.get("type") == "email":  # no variable names it: the server, and a mark of who writes to whom
        who = hashlib.sha256(json.dumps([cfg.get("from"), cfg.get("to")]).encode()).hexdigest()[:8]
        name = f":{cfg['name']}" if cfg.get("name") else ""  # two channels may differ only in what they write
        return f"{scope}:email:{cfg.get('host', '')}:{cfg.get('port', '')}:{who}{name}"
    return f"{scope}:{cfg.get('type')}:{cfg.get('url_env', '')}"
