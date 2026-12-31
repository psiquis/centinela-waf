"""Turns what is chosen in the wizard into a complete configuration."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from oaw import queries
from oaw.appliers import APPLIERS
from oaw.config import Config, parse_config
from oaw.errors import ConfigError
from oaw.inventory import model_secret_name
from oaw.llm import PROVIDERS
from oaw.messages import msg
from oaw.queries import DOMAIN
from oaw.sources import SOURCE_KINDS
from oaw.sources.capabilities import public_api_sources
from oaw.waf import CONDITIONS, REGISTRY

CLAUDE_MODEL = "claude-opus-5-6"

WAFS: dict[str, dict[str, Any]] = {
    k: {"name": w.name, "direct": k in APPLIERS, "where": w.where, "template": w.template}
    | ({"permissions": [*a.permissions], "writing": a.writing} if (a := APPLIERS.get(k)) else {})
    for k, w in REGISTRY.items()
}
SIEMS = {
    k: {"name": t.name, "summary": t.summary, "where": t.where}
    for k, t in SOURCE_KINDS.items()
    if k != "file" and not t.vendor_api
}
# the own API of the other WAFs: what the connection needs, what each service adds and what can be left out
API_SOURCES = {
    k: {**x, "connection_fields": [*x["connection_required"], "ca"], "one_domain": k == "f5_xc"}
    for k, x in public_api_sources().items()
    if k != "cloudflare"
}
PROVIDERS_OFFERED = [
    {"id": p.id, "name": p.name, "url": p.url, "needs_secret": p.needs_secret, "needs_url": not p.url}
    for p in PROVIDERS.values()
]


def query(kind: str, siem: Mapping[str, Any], domain: str) -> dict[str, Any]:
    """Starting query for the wizard. It can be edited in the file."""
    return queries.query(
        kind, str(siem.get("template") or "cloudflare"), str(siem.get("index", "")), domain,
        domain_field=str(siem.get("domain_field") or ""), time_field=str(siem.get("time_field") or ""),
    )  # fmt: skip


def _source(e: Mapping[str, Any], domain: str) -> dict[str, Any]:
    siem = e.get("siem") or {}
    kind = siem.get("type")
    if kind in API_SOURCES:
        return _api_source(e, str(kind), domain)
    if kind not in SIEMS:
        raise ConfigError(msg("choose_log_source"))
    if kind == "cloudflare":
        if e.get("waf") != "cloudflare":
            raise ConfigError(msg("cloudflare_analytics_needs_cloudflare"))
        url = {k: siem[k] for k in ("url", "pause") if k in siem}  # only filled in by the demo
        return {"type": "cloudflare", "secret_env": "CLOUDFLARE_TOKEN", **url}
    f = {"type": kind, "url": str(siem.get("url", "")), "secret_env": "SIEM_SECRET", **query(kind, siem, domain)}
    if kind == "opensearch" and siem.get("user"):
        f["user"] = str(siem["user"])
    if kind == "xsiam":
        f |= {"key_id": str(siem.get("key_id", "")), "key_type": siem.get("key_type") or "advanced"}
    if siem.get("ca"):
        f["ca"] = str(siem["ca"])
    return f


def _api_source(e: Mapping[str, Any], kind: str, domain: str) -> dict[str, Any]:
    """The own API of the WAF. The website of each service is its domain, unless the source is for only one."""
    given, api = e.get("siem") or {}, API_SOURCES[kind]
    if api["one_domain"] and len(e.get("domains") or []) > 1:
        raise ConfigError(msg("log_source_one_domain"))
    f = {"type": kind, "secret_env": "SIEM_SECRET"}
    for key in (*api["connection_fields"], *(x["key"] for x in api["service_fields"])):
        value = domain if key == "host" else str(given.get(key) or "").strip()
        if value:
            f[key] = value
        elif key in api["connection_required"]:
            raise ConfigError(msg("source_field_not_valid", field=key))
    return f


def _models(m: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """The sections of the configuration about models, and the keys that come with them."""
    mode = m.get("mode") or "none"
    local: dict[str, Any] = {"url": str(m.get("url") or PROVIDERS["ollama"].url)}
    if m.get("allow_http"):
        local["allow_http"] = True
    name, claude = str(m.get("local") or ""), str(m.get("claude") or CLAUDE_MODEL)
    if mode == "none":
        return {}, {}
    if mode in ("local", "mixed") and not name:
        raise ConfigError(msg("choose_local_model"))
    if mode == "local":
        return {"llm": {"type": "ollama", "model": name, **local}}, {}
    if mode == "claude":
        return {"llm": {"type": "anthropic", "model": claude, "secret_env": "ANTHROPIC_API_KEY"}}, {}
    if mode == "mixed":
        # two of the readings stay here; the advocate is another model, so that they do not share the same mistakes
        here, there = {"connection": "local", "model": name}, {"connection": "claude", "model": claude}
        return {
            "models": {"local": {"provider": "ollama", **local},
                       "claude": {"provider": "anthropic", "secret_env": "ANTHROPIC_API_KEY"}},
            "agents": {"traffic": here, "advocate": there, "rule": here, "writer": there},
        }, {}  # fmt: skip
    if mode != "agents":
        raise ConfigError(msg("choose_model"))
    models, keys = dict[str, Any](), dict[str, str]()
    for c in m.get("connections") or []:
        cid = str(c.get("id", ""))
        x = {k: c[k] for k in ("provider", "url", "allow_http") if c.get(k)}
        provider = PROVIDERS.get(str(x.get("provider")))
        if c.get("secret") or (provider and provider.needs_secret):  # without a new key, the one saved before
            x["secret_env"] = model_secret_name(cid)
        if c.get("secret"):
            keys[x["secret_env"]] = str(c["secret"]).strip()
        models[cid] = x
    return {"models": models, "agents": {k: a for k, a in (m.get("agents") or {}).items() if a}}, keys


def build(e: Mapping[str, Any], database: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Returns the configuration and the secrets, separately. Fails if something does not add up."""
    waf = e.get("waf")
    if waf not in WAFS:
        raise ConfigError(msg("choose_waf", names=", ".join(w["name"] for w in WAFS.values())))
    domains = e.get("domains") or []
    if not domains:
        raise ConfigError(msg("choose_domain"))
    services: dict[str, Any] = {}
    for d in domains:
        name = str(d.get("name", "")).strip().lower()
        if not DOMAIN.fullmatch(name):
            raise ConfigError(msg("domain_not_valid", domain=name[:60]))
        s: dict[str, Any] = {
            "domain": name, "waf": waf, "paths": e.get("paths") or [], "sensitive_paths": e.get("sensitive") or [],
            "window_minutes": int(e.get("window_minutes") or 10), "source": _source(e, name),
        }  # fmt: skip
        if waf == "cloudflare":
            enterprise = d.get("plan") == "enterprise"
            s["zone"] = str(d.get("id", ""))
            s["target"] = {"zone_name": name}
            # JA4 and the log action only exist on Enterprise
            s["conditions"] = [c for c in CONDITIONS[waf] if c != "ja4" or enterprise]
            s["waf_options"] = {"action": "log" if enterprise else "managed_challenge"}
            # ticking "apply" in the wizard is the explicit permission; without log, visitors notice the rule
            s["allow_apply"] = bool(e.get("apply"))
            s["allow_visitor_impact"] = bool(e.get("apply")) and not enterprise
            s["dual_approval"] = False  # the local panel is for one person and does not identify users
        services[name.replace(".", "-")[:40].strip("-")] = s
    if len(services) != len(domains):
        raise ConfigError(msg("repeated_domains"))
    cfg: dict[str, Any] = {"database": database, "services": services}
    if e.get("language") not in (None, "", "en"):
        cfg["language"] = e["language"]
    if waf == "cloudflare":
        cf = {"secret_env": "CLOUDFLARE_TOKEN", "allow_apply": bool(e.get("apply"))}
        cfg["cloudflare"] = cf | ({"url": e["cloudflare_url"]} if e.get("cloudflare_url") else {})
    models, model_keys = _models(e.get("model") or {})
    cfg |= models
    added = e.get("secrets") or {}
    secret_values = {
        k: str(added[k]).strip() for k in ("CLOUDFLARE_TOKEN", "SIEM_SECRET", "ANTHROPIC_API_KEY") if added.get(k)
    } | model_keys
    if any("\n" in v for v in secret_values.values()):
        raise ConfigError(msg("secret_line_breaks"))
    parse_config(cfg)
    return cfg, secret_values


def to_toml(cfg: Mapping[str, Any]) -> str:
    """Readable TOML. It only covers the types the configuration uses."""

    def value(v: Any) -> str:
        if isinstance(v, Mapping):
            return "{ " + ", ".join(f"{json.dumps(k)} = {value(x)}" for k, x in v.items()) + " }"
        if isinstance(v, (list, tuple)):
            return "[" + ", ".join(value(x) for x in v) + "]"
        if isinstance(v, date):
            return v.isoformat()
        return json.dumps(v, ensure_ascii=False)

    def table(d: Mapping[str, Any], url_path: str) -> list[str]:
        lines = [f"[{url_path}]"] if url_path else []
        subtables = {k: v for k, v in d.items() if isinstance(v, Mapping) and k != "filter"}
        lines += [f"{k} = {value(v)}" for k, v in d.items() if k not in subtables]
        for k, v in subtables.items():
            name = f"{url_path}.{k}" if url_path else k
            # a table that only groups others needs no header
            group_only = bool(v) and all(isinstance(x, Mapping) for x in v.values())
            lines += ["", *(table(v, name)[1:] if group_only else table(v, name))]
        return lines

    return "\n".join(table(cfg, "")).strip() + "\n"


def save(path: Path, cfg: Mapping[str, Any], secret_values: Mapping[str, str]) -> Config:
    """Writes both files with closed permissions and so that they are never left half done."""

    def write(destination: Path, text: str) -> None:
        tmp = destination.with_name(destination.name + ".new")
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            f.write(text)
        tmp.replace(destination)

    config = parse_config(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    write(path.with_name("secrets.env"), "".join(f"{k}={v}\n" for k, v in secret_values.items()))
    write(path, "# Generated by the Open Autonomous WAF panel. It can be edited by hand.\n" + to_toml(cfg))
    return config
