"""Reading and validation of the configuration. A misspelled key is an error, not a warning."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from oaw.clients.cloudflare import ZONE_RE
from oaw.deploy import validate_target
from oaw.engine import Thresholds
from oaw.errors import ConfigError
from oaw.http import Network
from oaw.i18n import LANGUAGES
from oaw.llm import CONNECTION_KEYS, check_connection
from oaw.messages import Message, msg
from oaw.model import FIELDS, JA4, PATH_RE, UA_TOKEN, Rule
from oaw.sources import API_TEMPLATES, FIELD_TEMPLATES, SOURCE_KINDS
from oaw.sources.capabilities import API_TYPES, SERVICE_FIELDS, fed_conditions
from oaw.waf import CONDITIONS, REGISTRY, blocks, compile_rule, validate_options


@dataclass(frozen=True)
class Service:
    name: str
    waf: str
    source: dict[str, Any]
    field_names: dict[str, str]
    paths: tuple[str, ...]
    sensitive: tuple[str, ...]
    ua_tokens: tuple[str, ...]
    allowed_conditions: tuple[str, ...]
    exceptions: tuple[Rule, ...]
    thresholds: Thresholds
    waf_options: dict[str, Any]
    zone: str = ""
    domain: str = ""  # name to display
    window_minutes: int = 10
    delay_minutes: int = 5
    baseline_days: int = 7
    min_baseline_days: float = 6.0
    max_events: int = 500_000
    tenant: str = "local"
    waf_secret_env: str = ""  # own token to write to the WAF; if missing, the one in [cloudflare]
    use_llm: bool = True
    allow_apply: bool = False  # OAW may create rules in the WAF of this service
    dual_approval: bool | None = None  # None: yes when the action affects visitors
    allow_visitor_impact: bool = False  # may create rules that do more than log
    allow_block: bool = False  # may request a blocking action
    actors: tuple[dict[str, Any], ...] = ()  # known traffic that is not taken for an attack
    target: dict[str, str] = field(default_factory=dict)  # where in the WAF a person has to deploy the rule
    protect_crawlers: bool = True  # alert but no rule for the networks of the known crawlers

    @property
    def limits(self) -> tuple[Message, ...]:
        """What the logs of this service cannot say, told before it surprises anyone."""
        out = []
        if not {"asn", "ja4"} & set(self.field_names):
            out.append(msg("no_identity"))
        if not {"asn", "ja4"} & set(CONDITIONS.get(self.waf, ())):
            out.append(msg("waf_no_identity"))
        if "waf_action" not in self.field_names:
            out.append(msg("no_waf_action"))
        if self.sampled:
            out.append(msg("logs_sampled"))
        if not self.has_status:
            out.append(msg("no_status"))
        if self.source.get("type") in API_TYPES and "asn" not in self.field_names:
            out.append(msg("no_asn"))
        return tuple(out)

    @property
    def sampled(self) -> bool:
        """The source gives a sample of the traffic: counts are not totals."""
        kind = SOURCE_KINDS.get(str(self.source.get("type")))
        return bool(kind and kind.sampled)

    @property
    def has_status(self) -> bool:
        """Whether the logs carry the response status."""
        return "status" in self.field_names

    def cutoff(self, now: int) -> int:
        """The end of the last closed window whose logs should already be there."""
        step = self.window_minutes * 60
        return (now - self.delay_minutes * 60) // step * step


@dataclass(frozen=True)
class Config:
    database: str
    expiry_hours: int
    silence_hours: int
    services: dict[str, Service]
    llm: dict[str, Any] | None = None  # the simple case, as written: ``models`` and ``agents`` already include it
    notifications: list[dict[str, Any]] = field(default_factory=list)
    cloudflare: dict[str, Any] = field(default_factory=dict)
    soc: bool = False  # the inventory is in the database, not in this file
    tenant_notifications: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)  # inventory services that cannot be started
    tenant_names: dict[str, str] = field(default_factory=dict)  # visible name of each tenant of the inventory
    retention_days: int = 400  # audit log and closed alerts
    network: Network = field(
        default_factory=Network
    )  # internal destinations that addresses set from the web may point to
    use_proxy: bool = False
    idle_minutes: int = 60  # session without activity from the person
    reminder_hours: int = 4  # pending alert that keeps happening; 0 turns it off
    service_timeout_seconds: int = 300  # how long a service may take on each pass
    workers: int = 4  # services watched at once
    audit: dict[str, Any] = field(default_factory=dict)  # where the audit log is forwarded
    # SOC mode: what only the server file can allow, per "tenant/service" or "tenant/*"
    permissions: dict[str, dict[str, bool]] = field(default_factory=dict)
    public_url: str = ""  # where people reach the console: notifications link to it
    language: str = "en"  # of the briefs and the notifications, where a client does not say otherwise
    tenant_languages: dict[str, str] = field(default_factory=dict)  # language of each client's notifications
    # the mail server email channels without one of their own use: [mail_server], or the one set in the console
    mail_server: dict[str, Any] = field(default_factory=dict)
    mail_server_from_web: bool = False

    def mail(self) -> tuple[dict[str, Any], Network | None]:
        """The mail server, and where it may point: what a web user typed is held to the network rules."""
        return self.mail_server, self.network if self.mail_server_from_web else None

    models: dict[str, dict[str, Any]] = field(default_factory=dict)  # connections with model providers
    agents: dict[str, dict[str, Any] | None] = field(default_factory=dict)  # role -> {connection, model}
    review_timeout: int = 80  # seconds each reviewer has
    review_budget: int = 120  # seconds an alert waits for the whole panel, at most
    models_from_web: frozenset[str] = frozenset()  # entered in the console: they follow the rules of [network]
    agents_from_web: bool = False


# how each number and each list is called for someone who does not see the configuration
_NUMBER_MESSAGES = {
    "window_minutes": "config_window_range",
    "delay_minutes": "config_delay_range",
    "baseline_days": "config_baseline_days_range",
    "min_baseline_days": "config_min_baseline_days_range",
    "max_events": "config_max_events_range",
}
_LIST_MESSAGES = {
    "paths": "config_paths_not_valid",
    "sensitive_paths": "config_sensitive_paths_not_valid",
    "ua_tokens": "config_ua_tokens_not_valid",
}


def _keys(where: str, data: Any, allowed_ones: set[str]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigError(f"{where}: a table was expected", public=msg("config_bad_format"))
    extra = set(data) - allowed_ones
    if extra:
        raise ConfigError(f"{where}: unknown keys: {', '.join(sorted(extra))}", public=msg("config_unknown_data"))
    return data


def _number(where: str, v: Any, kind: type, minimum: float, maximum: float) -> Any:
    if isinstance(v, bool) or not isinstance(v, int if kind is int else (int, float)) or not minimum <= v <= maximum:
        code = _NUMBER_MESSAGES.get(where.rpartition(".")[2], "config_threshold_range")
        raise ConfigError(
            f"{where}: must be a number between {minimum:g} and {maximum:g}",
            public=msg(code, minimum=f"{minimum:g}", maximum=f"{maximum:g}"),
        )
    return kind(v)


def _texts(where: str, v: Any, pattern: re.Pattern[str]) -> tuple[str, ...]:
    if not isinstance(v, list) or not all(isinstance(x, str) and pattern.fullmatch(x) for x in v):
        public = msg(_LIST_MESSAGES.get(where.rpartition(".")[2], "config_value_not_valid"))
        raise ConfigError(f"{where}: contains some value that is not valid", public=public)
    return tuple(v)


THRESHOLD_LIMITS: dict[str, tuple[type, float, float]] = {
    "max_collateral": (float, 0.00001, 0.01),
    "min_coverage": (float, 0.1, 1),
    "min_effect": (float, 0.1, 3),
    "min_share": (float, 0.001, 0.5),
    "min_requests": (int, 10, 1_000_000),
    "min_signals": (int, 1, 5),
    "min_baseline": (int, 5_000, 1_000_000_000),
    "min_weekday_days": (int, 7, 60),
    "max_rules": (int, 1, 3),
    "volume_factor": (float, 2, 50),
    "min_volume_excess": (int, 50, 10_000_000),
    "max_visitor_assets": (float, 0.01, 1),
    "shared_clients": (int, 2, 100_000),
    "holdout_days": (int, 0, 30),
    "max_novelty": (float, 0.0001, 1),
    "cluster_cap": (float, 1, 1_000),
    "min_observed": (int, 1, 1_000),
    "few_clients": (int, 1, 1_000),
    "focus_groups": (int, 1, 5),
}
SOURCE_KEYS = {
    "type", "query", "secret_env", "index", "time_field", "filter", "template", "fields", "zone", "with_ja4",
    *(o for t in SOURCE_KINDS.values() for o in t.options),
    *(f["key"] for fields_of in SERVICE_FIELDS.values() for f in fields_of),
}  # fmt: skip
MAX_ACTORS = 100
MAX_EVENTS = 1_000_000  # records of one window: each worker may hold that many at once
# pieces carried by the User-Agent of any browser: on their own they identify nobody
_BROWSERS = (
    "mozilla/ (windows nt ; win; x) applewebkit/ (khtml, like gecko) chrome/ safari/ edg/ version/ mobile/ "
    "(macintosh; intel mac os x ) (x; linux x_) (iphone; cpu iphone os like mac os x) (linux; android ; k) "
    "gecko/ firefox/ opr/"
)


def _strip_versions(text: str) -> str:
    return re.sub(r"[0-9.]+", "", text.lower())


def validate_actor(d: Any) -> dict[str, Any]:
    """A known actor: a network (``asn``), a piece of User-Agent (``ua``) or both at once."""

    def bad(public: str) -> ConfigError:
        return ConfigError(f"known_actors: {public}", public=public)

    d = _keys("known_actors", d, {"asn", "ua", "note", "expires"})
    asn, ua, note, expires = d.get("asn", 0), d.get("ua", ""), d.get("note"), d.get("expires")
    if type(asn) is not int or not 0 <= asn < 2**32:
        raise bad(msg("actor_asn_number"))
    if not isinstance(ua, str) or len(ua) > 200 or not ua.isprintable():
        raise bad(msg("actor_ua_not_valid"))
    ua = ua.strip()
    if not asn and not ua:
        raise bad(msg("actor_needs_network_or_ua"))
    if ua and len(ua) < 4:
        raise bad(msg("actor_ua_too_short"))
    if ua and not asn and _strip_versions(ua) in _BROWSERS:
        raise bad(msg("actor_ua_any_browser"))
    if not isinstance(note, str) or not note.strip() or len(note) > 200:
        raise bad(msg("actor_note_required"))
    if expires is not None and expires != "":
        try:
            day = expires if type(expires) is date else date.fromisoformat(str(expires))
            next_day = day + timedelta(days=1)
        except (ValueError, OverflowError) as e:
            raise bad(msg("actor_expiry_format")) from e
        expires = int(datetime(next_day.year, next_day.month, next_day.day, tzinfo=UTC).timestamp())
    return {"asn": asn, "ua": ua, "note": note.strip(), "expires": expires or None}


def _boolean(where: str, v: Any) -> bool:
    if not isinstance(v, bool):
        raise ConfigError(f"{where}: must be true or false", public=msg("config_boolean"))
    return v


_SAMPLE: dict[str, str | int] = {
    "ja4": "t13d1516h2_8daaf6152771_b186095e22b6", "asn": 64500, "ua": "Chrome/", "method": "GET", "path": "/x",
}  # fmt: skip
assert JA4.fullmatch(str(_SAMPLE["ja4"]))  # noqa: S101


def _try_rule(where: str, waf: str, allowed_conditions: tuple[str, ...], options: dict[str, Any]) -> None:
    """If no rule can be written with this configuration, it is known now and not in the middle of an attack."""
    try:
        compile_rule(Rule.of({k: _SAMPLE[k] for k in allowed_conditions}), waf, options=options)
    except (ValueError, TypeError, KeyError, AttributeError) as e:
        public = msg("rule_not_compilable")
        raise ConfigError(f"{where}: a test rule cannot be compiled", public=public) from e


def _service(name: str, d: Any) -> Service:
    q = f"services.{name}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", name):
        public = msg("service_id_not_valid")
        raise ConfigError(f"{q}: use lowercase letters, numbers and hyphens", public=public)
    d = _keys(q, d, {
        "waf", "source", "paths", "sensitive_paths", "ua_tokens", "conditions", "exceptions", "thresholds",
        "waf_options", "window_minutes", "delay_minutes", "baseline_days", "zone", "domain", "min_baseline_days",
        "max_events", "allow_apply", "dual_approval", "allow_visitor_impact", "allow_block",
        "known_actors", "target", "protect_crawlers",
    })  # fmt: skip
    waf = d.get("waf")
    if waf not in CONDITIONS:
        public = msg("choose_waf", names=", ".join(w.name for w in REGISTRY.values()))
        raise ConfigError(f"{q}.waf: options: {', '.join(CONDITIONS)}", public=public)
    source = _keys(f"{q}.source", d.get("source"), SOURCE_KEYS)
    kind = str(source.get("type"))
    vendor_only = kind in API_TYPES and kind != "cloudflare"  # Cloudflare analytics is older: see the inventory
    if vendor_only and waf not in API_TYPES[kind]:
        public = msg("log_source_wrong_waf", source=kind)
        raise ConfigError(f"{q}.source: {kind} cannot read the logs of {waf}", public=public)
    default_value = (
        "cloudflare_analytics" if kind == "cloudflare" else API_TEMPLATES.get((kind, str(waf)), "normalized")
    )
    template = source.get("template", default_value)
    if vendor_only:  # the source decides what each record is called
        allowed_templates = template == default_value
    else:  # a SIEM may keep the names of Cloudflare analytics, not those of the other APIs
        allowed_templates = template == "cloudflare_analytics" or template not in API_TEMPLATES.values()
    if template not in FIELD_TEMPLATES or not allowed_templates:
        public = msg("log_field_format_not_valid")
        raise ConfigError(f"{q}.source.template: options: {', '.join(FIELD_TEMPLATES)}", public=public)
    own_fields = _keys(f"{q}.source.fields", source.get("fields", {}), set(FIELD_TEMPLATES["normalized"]))
    if not all(isinstance(v, str) and v for v in own_fields.values()):
        public = msg("log_field_names_text")
        raise ConfigError(f"{q}.source.fields: every field must be text", public=public)
    if own_fields and kind in ("azure_logs", "aws_logs"):  # their names are part of the query
        public = msg("log_fields_fixed")
        raise ConfigError(f"{q}.source.fields: {kind} does not allow it", public=public)
    sensitive = _texts(f"{q}.sensitive_paths", d.get("sensitive_paths", []), PATH_RE)
    paths = tuple(dict.fromkeys((*_texts(f"{q}.paths", d.get("paths", []), PATH_RE), *sensitive)))
    if "/" in paths:
        public = msg("path_root_matches_all")
        raise ConfigError(f"{q}.paths: '/' matches everything, give specific prefixes", public=public)
    fed = fed_conditions(str(waf)) if vendor_only else set(FIELDS)
    allowed_conditions = tuple(d.get("conditions", [c for c in CONDITIONS[waf] if c in fed]))
    if not allowed_conditions or not set(allowed_conditions) <= set(CONDITIONS[waf]):
        public = msg("waf_condition_not_supported")
        raise ConfigError(f"{q}.conditions: {waf} only accepts {', '.join(CONDITIONS[waf])}", public=public)
    if unfed := [c for c in allowed_conditions if c not in fed]:
        public = msg("condition_not_in_logs", conditions=", ".join(unfed))
        raise ConfigError(f"{q}.conditions: {kind} logs do not carry {', '.join(unfed)}: remove it", public=public)
    th = _keys(f"{q}.thresholds", d.get("thresholds", {}), {f.name for f in fields(Thresholds)})
    try:
        exceptions = tuple(Rule.of(_keys(f"{q}.exceptions", e, set(FIELDS))) for e in d.get("exceptions", []))
    except ValueError as e:
        raise ConfigError(f"{q}.exceptions: {e}", public=msg("exception_not_valid")) from e
    tokens = _texts(f"{q}.ua_tokens", d.get("ua_tokens", []), UA_TOKEN)
    # an exception with a token or a path that is not recorded would protect nothing
    extra_ua = [str(r.as_dict()["ua"]) for r in exceptions if "ua" in r.as_dict()]
    extra_path = [str(r.as_dict()["path"]) for r in exceptions if "path" in r.as_dict()]
    zone = d.get("zone", "")
    if zone and not (isinstance(zone, str) and ZONE_RE.fullmatch(zone)):
        public = msg("zone_not_valid")
        raise ConfigError(f"{q}.zone: must be the 32-character identifier of the domain", public=public)
    if kind in ("azure_logs", "aws_logs"):
        source = {**source, "product": waf}
    if source.get("type") == "cloudflare":
        source = {"zone": zone, "with_ja4": "ja4" in allowed_conditions, **source}
        if not zone:
            public = msg("connection_zone_missing")
            raise ConfigError(f"{q}.zone: the cloudflare source needs the domain identifier", public=public)
    window = _number(f"{q}.window_minutes", d.get("window_minutes", 10), int, 1, 1_440)
    if 1_440 % window:
        public = msg("window_must_divide_day")
        raise ConfigError(f"{q}.window_minutes: must divide the day into equal parts (10, 15, 60...)", public=public)
    days = _number(f"{q}.baseline_days", d.get("baseline_days", 7), int, 1, 60)
    options = validate_options(str(waf), d.get("waf_options", {}))
    permissions: dict[str, Any] = {}
    for k in ("allow_apply", "dual_approval", "allow_visitor_impact", "allow_block", "protect_crawlers"):
        if k in d:
            permissions[k] = _boolean(f"{q}.{k}", d[k])
    if blocks(str(waf), options) and not permissions.get("allow_block"):
        public = msg("block_needs_permission")
        raise ConfigError(f"{q}.waf_options.action: blocking needs allow_block = true", public=public)
    _try_rule(q, str(waf), allowed_conditions, options)
    actors = d.get("known_actors", [])
    if not isinstance(actors, list) or len(actors) > MAX_ACTORS:
        public = msg("too_many_actors", maximum=MAX_ACTORS)
        raise ConfigError(f"{q}.known_actors: {public}", public=public)
    return Service(
        name=name, waf=waf, source=source, field_names={**FIELD_TEMPLATES[template], **own_fields},
        paths=tuple(dict.fromkeys((*paths, *extra_path))), sensitive=sensitive,
        ua_tokens=tuple(dict.fromkeys((*tokens, *extra_ua))), allowed_conditions=allowed_conditions, exceptions=exceptions,
        thresholds=Thresholds(**{k: _number(f"{q}.thresholds.{k}", v, *THRESHOLD_LIMITS[k]) for k, v in th.items()}),
        waf_options=options,
        actors=tuple(validate_actor(a) for a in actors),
        target=validate_target(str(waf), d.get("target")),
        **permissions,
        zone=zone,
        domain=str(d.get("domain", ""))[:253],
        window_minutes=window, baseline_days=days,
        delay_minutes=_number(f"{q}.delay_minutes", d.get("delay_minutes", 5), int, 0, 1_440),
        min_baseline_days=_number(f"{q}.min_baseline_days", d.get("min_baseline_days", days * 6 / 7), float, 0, days),
        max_events=_number(f"{q}.max_events", d.get("max_events", 500_000), int, 1_000, MAX_EVENTS),
    )  # fmt: skip


PERMISSIONS = {"allow_block": True, "allow_visitor_impact": True, "dual_approval": False}  # the value that relaxes
_PERMISSION_KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,39}/(\*|[a-z0-9][a-z0-9-]{0,39})")


def _permissions(d: Any, mode: str) -> dict[str, dict[str, bool]]:
    if not isinstance(d, dict):
        raise ConfigError('permissions: [permissions."tenant/service"] was expected')
    if d and mode != "soc":
        raise ConfigError("permissions is for soc mode: in local mode put the keys in [services.name]")
    out = {}
    for name, keys in d.items():
        if not _PERMISSION_KEY.fullmatch(name):
            raise ConfigError(f'permissions."{name}": use "tenant/service" or "tenant/*"')
        keys = _keys(f'permissions."{name}"', keys, set(PERMISSIONS))
        out[name] = {k: _boolean(f'permissions."{name}".{k}', v) for k, v in keys.items()}
    return out


AGENT_ROLES = ("traffic", "advocate", "rule", "writer")
_LLM_KEYS = {"type", "model", "url", "secret_env", "ca", "allow_http", "wait", "effort"}
_LLM_TYPES = {"ollama": "ollama", "anthropic": "anthropic", "openai": "openai_compatible"}


def _single_model(llm: Any) -> tuple[dict[str, Any], str]:
    """[llm]: one connection and one model for every role."""
    if isinstance(llm, dict) and (llm.get("debate") or "judge" in llm):
        raise ConfigError(
            "llm: debate and judge no longer exist. Every alert is now read by a panel of reviewers: remove them to use "
            "this model for all of them, or give each one its own in [models.<name>] and [agents] (see docs/models.md)"
        )
    _keys("llm", llm, _LLM_KEYS | {"debate"})
    if llm.get("type") not in _LLM_TYPES:
        raise ConfigError(f"unknown LLM: {llm.get('type')}. Options: {', '.join(_LLM_TYPES)}")
    if not isinstance(llm.get("model"), str) or not llm["model"]:
        raise ConfigError("the LLM has no model configured")
    out = {k: v for k, v in llm.items() if k in CONNECTION_KEYS}
    provider = _LLM_TYPES[llm["type"]]
    if provider == "openai_compatible" and "//api.openai.com" in str(llm.get("url", "")):
        provider = "openai"
    return {**out, "provider": provider}, llm["model"]


def validate_agent(role: str, a: Any, models: Mapping[str, Any]) -> dict[str, Any] | None:
    """{connection, model}, or nothing if the role is left empty."""
    if not a:
        return None
    a = _keys(f"agents.{role}", a, {"connection", "model"})
    if a.get("connection") not in models:
        public = msg("model_connection_missing", name=str(a.get("connection", ""))[:40])
        raise ConfigError(f"agents.{role}: there is no [models.{a.get('connection')}]", public=public)
    model = a.get("model")
    if not isinstance(model, str) or not model.strip() or len(model) > 200 or not model.isprintable():
        raise ConfigError(f"agents.{role}: model is missing", public=msg("model_name_not_valid"))
    return {"connection": a["connection"], "model": model.strip()}


def _models(d: dict[str, Any]) -> dict[str, Any]:
    """What [llm], [models.<name>] and [agents] say together, as fields of ``Config``."""
    models = d.get("models", {})
    if not isinstance(models, dict):
        raise ConfigError("models: [models.name] was expected")
    models = {name: dict(_keys(f"models.{name}", m, CONNECTION_KEYS)) for name, m in models.items()}
    given = _keys("agents", d.get("agents", {}), {*AGENT_ROLES, "timeout_seconds", "budget_seconds"})
    default: dict[str, Any] | None = None
    if d.get("llm") is not None:
        if "llm" in models:
            raise ConfigError("models.llm: that name is the one of the [llm] section")
        models["llm"], model = _single_model(d["llm"])
        default = {"connection": "llm", "model": model}
    for name, m in models.items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", name):
            raise ConfigError(f"models.{name}: use lowercase letters, numbers and hyphens")
        check_connection(name, m)
    budget = _number("agents.budget_seconds", given.get("budget_seconds", 120), int, 5, 240)
    wait = min(240, max(1, _number("llm.wait", (d.get("llm") or {}).get("wait", 80), int, 1, 3_600)))
    timeout = _number("agents.timeout_seconds", given.get("timeout_seconds", wait), int, 1, 240)
    return {
        "models": models, "review_budget": budget, "review_timeout": min(timeout, budget),
        "agents": {role: validate_agent(role, given.get(role, default), models) for role in AGENT_ROLES} if models else {},
    }  # fmt: skip


def parse_config(d: Any) -> Config:
    d = _keys(
        "configuration",
        d,
        {
            "mode",
            "database",
            "expiry_hours",
            "silence_hours",
            "services",
            "llm",
            "notifications",
            "mail_server",
            "cloudflare",
            "retention_days",
            "network",
            "idle_minutes",
            "reminder_hours",
            "service_timeout_seconds",
            "workers",
            "audit",
            "permissions",
            "public_url",
            "models",
            "agents",
            "language",
        },
    )
    language = d.get("language", "en")
    if language not in LANGUAGES:
        raise ConfigError(f"language: options: {', '.join(LANGUAGES)}")
    network = _keys("network", d.get("network", {}), {"allowed", "use_proxy"})
    allowed = network.get("allowed", [])
    if not isinstance(allowed, list) or not all(isinstance(x, str) and x for x in allowed):
        raise ConfigError("network.allowed: a list of names, addresses or networks was expected")
    mode = d.get("mode", "local")
    if mode not in ("local", "soc"):
        raise ConfigError("mode: options: local, soc")
    services = d.get("services", {})
    if mode == "soc" and services:
        raise ConfigError("in soc mode the services are registered in the database, not in [services]")
    if mode == "local" and (not isinstance(services, dict) or not services):
        raise ConfigError("at least one service is needed: [services.name]")
    if not d.get("llm") and not d.get("models") and set(d.get("agents") or ()) & set(AGENT_ROLES):
        raise ConfigError("agents: there is no [models.<name>] to connect them to")
    cf = _keys("cloudflare", d.get("cloudflare", {}), {"secret_env", "allow_apply", "url", "description_names"})
    permissions = _permissions(d.get("permissions", {}), mode)
    public_url = str(d.get("public_url", "")).rstrip("/")
    if public_url and not re.fullmatch(r"https?://[A-Za-z0-9.\[\]:-]{1,253}(/[A-Za-z0-9._~/-]{0,200})?", public_url):
        raise ConfigError("public_url: the address of the console, such as https://oaw.example")
    notifications = d.get("notifications", [])
    if not isinstance(notifications, list):
        raise ConfigError("notifications: [[notifications]] was expected")
    # imported here: notifications reads this module's neighbours, so it cannot be at the top
    from oaw.notifications import channel_key, check_channel, subscription

    notifications = [check_channel(a) for a in notifications]
    from oaw.mail import check_server

    mail_server = check_server(d["mail_server"]) if "mail_server" in d else {}
    # only the file's, on purpose: the global channels are told when the console's server changes, so they cannot
    # depend on it, or whoever takes over an administrator session could silence that notice
    if not mail_server and any(a["type"] == "email" and "host" not in a for a in notifications):
        raise ConfigError("notifications: an email channel without host needs [mail_server] in this file")
    by_key: dict[str, dict[str, Any]] = {}
    for a in notifications:  # a channel is known by its key: one written twice is told everything once
        same = by_key.setdefault(channel_key("global", a), a)
        if subscription(same) != subscription(a):
            raise ConfigError("notifications: two entries for the same channel ask for different events")
    notifications = list(by_key.values())
    audit = _keys("audit", d.get("audit", {}), {"syslog", "webhook_env", "signature_env", "ca", "allow_http"})
    syslog = audit.get("syslog")
    if syslog is not None and not (
        isinstance(syslog, str) and re.fullmatch(r"(udp|tcp)://[A-Za-z0-9.-]{1,253}:[0-9]{1,5}", syslog)
    ):
        raise ConfigError("audit.syslog: udp://server:port or tcp://server:port")
    return Config(
        database=str(d.get("database", "oaw.db")),
        expiry_hours=_number("expiry_hours", d.get("expiry_hours", 24), int, 1, 720),
        silence_hours=_number("silence_hours", d.get("silence_hours", 6), int, 0, 720),
        services={n: _service(n, s) for n, s in services.items()}, llm=d.get("llm"), notifications=notifications, cloudflare=cf,
        soc=mode == "soc",
        retention_days=_number("retention_days", d.get("retention_days", 400), int, 30, 3_650),
        network=Network(tuple(allowed)),
        use_proxy=_boolean("network.use_proxy", network.get("use_proxy", False)),
        idle_minutes=_number("idle_minutes", d.get("idle_minutes", 60), int, 5, 720),
        reminder_hours=_number("reminder_hours", d.get("reminder_hours", 4), int, 0, 168),
        service_timeout_seconds=_number("service_timeout_seconds", d.get("service_timeout_seconds", 300), int, 10, 3600),
        workers=_number("workers", d.get("workers", 4), int, 1, 16),
        audit=audit, permissions=permissions, public_url=public_url, language=language, mail_server=mail_server,
        **_models(d),
    )  # fmt: skip


def read_secrets(config: str | Path) -> dict[str, str]:
    """The environment variables, plus those in the ``secrets.env`` file the panel leaves next to the configuration."""
    file_path, values = Path(config).with_name("secrets.env"), {}
    if file_path.exists():
        if file_path.stat().st_mode & 0o077:
            raise ConfigError(f"{file_path} can be read by anyone: chmod 600 {file_path}")
        for line in file_path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()
    return {**values, **os.environ}


def load(path: str | Path, env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from e
    if env.get("OAW_DATABASE"):
        data["database"] = env["OAW_DATABASE"]
    return parse_config(data)
