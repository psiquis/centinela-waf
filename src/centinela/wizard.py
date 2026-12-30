"""Turns what is chosen in the wizard into a complete configuration."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from centinela import legacy, queries
from centinela.appliers import APPLIERS
from centinela.compilers import CONDITIONS, REGISTRY
from centinela.config import Config, parse_config
from centinela.errors import ConfigError
from centinela.messages import msg
from centinela.queries import DOMAIN
from centinela.sources import SOURCE_KINDS

CLAUDE_MODEL = "claude-opus-5-6"

WAFS: dict[str, dict[str, Any]] = {
    k: {"name": w.name, "direct": k in APPLIERS, "where": w.where, "template": w.template}
    | ({"permissions": [*a.permissions], "writing": a.writing} if (a := APPLIERS.get(k)) else {})
    for k, w in REGISTRY.items()
}
SIEMS = {k: {"name": t.name, "summary": t.summary, "where": t.where} for k, t in SOURCE_KINDS.items() if k != "file"}


def query(kind: str, siem: Mapping[str, Any], domain: str) -> dict[str, Any]:
    """Starting query for the wizard. It can be edited in the file."""
    return queries.query(
        kind, str(siem.get("template") or "cloudflare"), str(siem.get("index", "")), domain,
        domain_field=str(siem.get("domain_field") or ""), time_field=str(siem.get("time_field") or ""),
    )  # fmt: skip


def _source(e: Mapping[str, Any], domain: str) -> dict[str, Any]:
    siem = e.get("siem") or {}
    kind = siem.get("type")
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


def _llm(m: Mapping[str, Any]) -> dict[str, Any] | None:
    mode = m.get("mode", "none")
    local: dict[str, Any] = {
        "type": "ollama",
        "model": str(m.get("local", "")),
        "url": str(m.get("url") or "http://127.0.0.1:11434"),
    }
    if m.get("allow_http"):
        local["allow_http"] = True
    claude = {"type": "anthropic", "model": str(m.get("claude") or CLAUDE_MODEL), "secret_env": "ANTHROPIC_API_KEY"}
    debate = {"debate": bool(m.get("debate"))}
    if mode == "none":
        return None
    if mode in ("local", "mixed") and not local["model"]:
        raise ConfigError(msg("choose_local_model"))
    if mode == "local":
        return local | debate
    if mode == "claude":
        return claude | debate
    if mode == "mixed":
        return local | {"debate": True, "judge": claude}
    raise ConfigError(msg("choose_model"))


def build(e: Mapping[str, Any], database: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Returns the configuration and the secrets, separately. Fails if something does not add up."""
    waf = e.get("waf")
    if waf not in WAFS:
        raise ConfigError(msg("choose_waf"))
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
    if waf == "cloudflare":
        cf = {"secret_env": "CLOUDFLARE_TOKEN", "allow_apply": bool(e.get("apply"))}
        cfg["cloudflare"] = cf | ({"url": e["cloudflare_url"]} if e.get("cloudflare_url") else {})
    llm = _llm(e.get("model") or {})
    if llm:
        cfg["llm"] = llm
    added = e.get("secrets") or {}
    secret_values = {
        k: str(added[k]).strip() for k in ("CLOUDFLARE_TOKEN", "SIEM_SECRET", "ANTHROPIC_API_KEY") if added.get(k)
    }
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


def migrate_config(path: Path) -> list[str]:
    """Converts a 0.4.0 TOML file and its ``secretos.env`` to the current names. Returns what it did.

    Nothing is written unless the converted configuration is valid.
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    old_secrets, new_secrets = path.with_name("secretos.env"), path.with_name("secrets.env")
    convert = legacy.has_old_keys(data)
    if not convert and not old_secrets.exists():
        return [f"{path}: nothing to convert"]
    if old_secrets.exists() and new_secrets.exists():
        raise ConfigError(f"both {old_secrets} and {new_secrets} exist: keep only the right one")
    if convert:
        data = legacy.config(data)
    # the panel of 0.4.0 named the SIEM secret in Spanish and keeps a saved value by its name
    renamed = False
    for service in data.get("services", {}).values():
        if service.get("source", {}).get("secret_env") == "SIEM_SECRETO":
            service["source"]["secret_env"], renamed = "SIEM_SECRET", True
    parse_config(data)
    done = []
    if convert or renamed:
        backup = path.with_name(path.name + ".0.4.bak")
        mode = path.stat().st_mode & 0o777
        try:
            with os.fdopen(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode), "wb") as f:
                f.write(path.read_bytes())
        except FileExistsError as e:
            raise ConfigError(f"{backup} already exists: move it away first") from e
        tmp = path.with_name(path.name + ".new")
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, mode), "w", encoding="utf-8") as f:
            f.write("# Converted by oaw migrate-config. Comments are in the backup.\n" + to_toml(data))
        tmp.replace(path)
        done.append(f"{path}: converted (the original is in {backup})")
    if old_secrets.exists():
        # also when an earlier run stopped halfway: the file may be converted and the secrets not
        if any(x.get("source", {}).get("secret_env") == "SIEM_SECRET" for x in data.get("services", {}).values()):
            text = old_secrets.read_text(encoding="utf-8")
            if not re.search(r"(?m)^SIEM_SECRET=", text):
                tmp = old_secrets.with_name(old_secrets.name + ".new")
                with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                    f.write(re.sub(r"(?m)^SIEM_SECRETO=", "SIEM_SECRET=", text))
                tmp.replace(old_secrets)
        old_secrets.replace(new_secrets)
        done.append(f"{old_secrets} renamed to {new_secrets}")
    return done
