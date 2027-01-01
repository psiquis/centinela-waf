"""Secrets leave ``secrets.env`` when nothing needs them, and a tenant can be erased for good."""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Collection
from pathlib import Path

from oaw import intel
from oaw.config import Config
from oaw.errors import NotFoundError, OAWError
from oaw.inventory import MAIL_SERVER_SECRET, MAIL_SERVER_SETTING, MODEL_PREFIX, remove_secrets, tenant_prefix
from oaw.notifications import CHANNEL_SECRETS
from oaw.store import Store

log = logging.getLogger("oaw")


def _needed(db: Store) -> set[str]:
    """Those of active connections and channels of active tenants, and those that rules still in a WAF
    were created with: without them they could not be withdrawn."""
    q = "SELECT c.secret_env FROM connections c JOIN tenants t ON t.id=c.tenant WHERE c.active=1 AND t.active=1"
    used = {f[0] for f in db.db.execute(q)}
    for f in db.db.execute("SELECT notifications FROM tenants WHERE active=1"):
        used |= {a[k] for a in json.loads(f[0]) for k in CHANNEL_SECRETS if a.get(k)}
    used |= {f[0] for f in db.db.execute("SELECT secret_env FROM model_connections")}
    used.add(str(json.loads(db.setting(MAIL_SERVER_SETTING) or "{}").get("password_env", "")))
    active = {f[0] for f in db.db.execute("SELECT id FROM tenants WHERE active=1")}
    for key, value in db.settings_like(intel.SETTING).items():
        if key.removeprefix(intel.SETTING) in active:
            used |= {str(v.get("secret_env", "")) for v in json.loads(value).values()}
    for p in db.with_applied():
        used.add(str(p["applied"].get("secret", "")))
    return used - {""}


def _of_the_server(cfg: Config) -> set[str]:
    """The names the server file refers to."""
    from_file = [
        m for name, m in cfg.models.items() if name not in cfg.models_from_web
    ]  # the others are in ``_needed``
    server = {} if cfg.mail_server_from_web else cfg.mail_server  # the one of the console is in ``_needed``
    return {str(x[k]) for x in (cfg.cloudflare, *from_file, *cfg.notifications, cfg.audit, server)
            for k in x if str(k).endswith("_env") and x[k]}  # fmt: skip


def prune_secrets(db: Store, cfg: Config, secrets_file: Path, retired: Collection[str] = ()) -> list[str]:
    """Removes the secrets of tenants that nothing uses any more. Only names OAW gives itself, and those in
    ``retired``: what the server file refers to and what somebody added by hand is left alone."""
    if not cfg.soc or not secrets_file.exists():
        return []
    prefixes = (
        MODEL_PREFIX,
        MAIL_SERVER_SECRET,
        *(tenant_prefix(f[0]) for f in db.db.execute("SELECT id FROM tenants")),
    )
    needed = _needed(db) | _of_the_server(cfg)
    gone = remove_secrets(
        secrets_file, lambda name: (name.startswith(prefixes) or name in retired) and name not in needed
    )
    if gone:
        log.info("secrets no longer in use removed: %s", ", ".join(gone))
    return gone


def purge_tenant(db: Store, cfg: Config, secrets_file: Path, tenant: str, actor: str, *, force: bool = False) -> None:
    """Erases everything of a tenant: alerts, traffic history, connections, audit entries and secrets."""
    if not db.db.execute("SELECT 1 FROM tenants WHERE id=?", (tenant,)).fetchone():
        raise NotFoundError(f"tenant {tenant} does not exist")
    live = [p["id"] for p in db.with_applied() if p["tenant"] == tenant]
    if live and not force:
        raise OAWError(
            f"{tenant} still has rules in a WAF ({', '.join(live)}): withdraw them first, or use --force "
            "and remove them there by hand"
        )
    start = f"{tenant}/"
    prefix = tenant_prefix(tenant)
    others = tuple(tenant_prefix(f[0]) for f in db.db.execute("SELECT id FROM tenants WHERE id<>?", (tenant,)))
    # by the name each one has: those from before 0.9.0 do not start with ``prefix``
    own = {f[0] for f in db.db.execute("SELECT secret_env FROM connections WHERE tenant=?", (tenant,))}
    for f in db.db.execute("SELECT notifications FROM tenants WHERE id=?", (tenant,)):
        own |= {a[k] for a in json.loads(f[0]) for k in CHANNEL_SECRETS if a.get(k)}
    db.db.execute("PRAGMA secure_delete=ON")
    with db.transaction():
        mine = "SELECT id FROM proposals WHERE tenant=?"
        for table in ("notes", "deliveries", "outbox"):
            db.db.execute(f"DELETE FROM {table} WHERE proposal IN ({mine})", (tenant,))  # noqa: S608
        db.remove_audit("audit", f"proposal IN ({mine})", (tenant,), "tenant purge")
        db.db.execute("DELETE FROM proposals WHERE tenant=?", (tenant,))
        for table in ("windows", "traffic", "traffic_hourly", "window_attempts", "actors", "deployments"):
            db.db.execute(f"DELETE FROM {table} WHERE substr(service,1,?)=?", (len(start), start))  # noqa: S608
        for table in ("services", "connections", "notification_failures", "notices"):
            db.db.execute(f"DELETE FROM {table} WHERE tenant=?", (tenant,))  # noqa: S608
        db.db.execute("DELETE FROM tenants WHERE id=?", (tenant,))
        for f in db.db.execute("SELECT name, tenants, readonly FROM users").fetchall():
            kept = [x for x in json.loads(f["tenants"]) if x != tenant]
            read_only = [x for x in json.loads(f["readonly"]) if x != tenant]
            q = "UPDATE users SET tenants=?, readonly=? WHERE name=?"
            db.db.execute(q, (json.dumps(kept), json.dumps(read_only), f["name"]))
        # the profiles too: a new tenant with the same identifier must not be handed to whoever had the old one
        for f in db.db.execute("SELECT id, tenants FROM profiles").fetchall():
            kept = [x for x in json.loads(f["tenants"]) if x != tenant]
            db.db.execute("UPDATE profiles SET tenants=? WHERE id=?", (json.dumps(kept), f["id"]))
        for key in (f"connection_check:{start}", f"service_state:{start}"):
            db.db.execute("DELETE FROM settings WHERE substr(key,1,?)=?", (len(key), key))
        intel.save(db, tenant, {})
        where = "object=? OR substr(object, instr(object, ':') + 1, ?) = ?"
        db.remove_audit("admin_audit", where, (f"tenant:{tenant}", len(start), start), "tenant purge")
        db.audit_admin(actor, "purge", f"tenant:{tenant}", {"rules_left_in_waf": live})
    db.db.execute("VACUUM")
    db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    own -= _needed(db) | _of_the_server(cfg)
    remove_secrets(
        secrets_file,
        lambda name: (
            name in own
            or (name.startswith(prefix) and not any(name.startswith(o) for o in others if len(o) > len(prefix)))
        ),
    )
    log.info("%s: purged by %s (%s)", tenant, actor, os.path.basename(secrets_file))
