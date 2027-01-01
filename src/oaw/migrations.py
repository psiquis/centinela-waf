"""Upgrades a database created by an earlier version. Versions before 0.5.0 (schema 7) are not supported."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time

log = logging.getLogger("oaw")

OLDEST = 7  # the first schema this version can upgrade
# the field names 0.4.0 read by default, which 0.5.0 and 0.6.0 left behind in connections and services
_OLD_FIELDS = {"method": "metodo", "path": "ruta", "status": "estado", "waf_action": "accion_waf"}
# columns added by schema 8
_SCHEMA_8 = {
    "windows": {"minutes": "INTEGER NOT NULL DEFAULT 0"},
    "proposals": {"approval": "TEXT"},
    "audit": {"detail": "TEXT NOT NULL DEFAULT ''", "prev": "TEXT NOT NULL DEFAULT ''", "hash": "TEXT NOT NULL DEFAULT ''"},
    "admin_audit": {"data": "TEXT NOT NULL DEFAULT ''", "prev": "TEXT NOT NULL DEFAULT ''", "hash": "TEXT NOT NULL DEFAULT ''"},
    "tenants": {"language": "TEXT NOT NULL DEFAULT 'en'"},
}  # fmt: skip
# columns added by schema 9: the brief of each alert, what its reviewers said and until when they are awaited. The
# alerts of before keep them empty: ``brief.brief_of`` writes theirs from what they already hold
_SCHEMA_9 = {"proposals": {"brief": "TEXT", "panel": "TEXT", "panel_until": "INTEGER"}}
# schema 10: the optional second factor of each user
_SCHEMA_10 = {"users": {"totp_secret": "TEXT", "totp_pending": "TEXT", "totp_last": "INTEGER NOT NULL DEFAULT -1"}}
# schema 11 adds only a table, ``api_tokens``, and its index: the DDL creates both, there is nothing to repair
# schema 12 adds only a table, ``outbox``, and its index: the events of an alert after it was told. It starts empty:
# nothing that happened before the upgrade is told afterwards. What each channel is subscribed to lives in the
# channel itself (``events``), and a channel without it gets what it got before
# schema 13: what each window was worth. How many requests were really observed, if the source scales a sample back
# up, and how clustered in clients they were. The windows of before keep 0, which means "not known"
_SCHEMA_13 = {"windows": {"sampled": "INTEGER NOT NULL DEFAULT 0", "clustering": "REAL NOT NULL DEFAULT 0"}}
# schema 14: access profiles (a new table), the ones each user has and the tenants where an analyst only reads; the users
# of before have neither
_SCHEMA_14 = {"users": {"profiles": "TEXT NOT NULL DEFAULT '[]'", "readonly": "TEXT NOT NULL DEFAULT '[]'"}}
# permissions that from schema 8 only the configuration file of the server can grant
_SERVER_ONLY = ("allow_block", "allow_visitor_impact")
_ACTOR_TERM = 90 * 86_400  # given to the known actors added from the web without an end


def upgrade_data(db: sqlite3.Connection, version: int) -> None:
    """What each schema after ``version`` adds or repairs in a database that already has the current tables. In the
    same transaction."""
    if version < 8:
        _add_columns(db, _SCHEMA_8)
        _repair_field_names(db)
        _withdraw_permissions(db)
        db.execute("UPDATE actors SET expires=? WHERE expires IS NULL", (int(time.time()) + _ACTOR_TERM,))
    _add_columns(db, _SCHEMA_9)
    _add_columns(db, _SCHEMA_10)
    _add_columns(db, _SCHEMA_13)
    _add_columns(db, _SCHEMA_14)
    _keep_single_profile(db)


def _add_columns(db: sqlite3.Connection, tables: dict[str, dict[str, str]]) -> None:
    for table, columns in tables.items():
        present = {f["name"] for f in db.execute(f"PRAGMA table_info({table})")}
        for column, kind in columns.items():
            if column not in present:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")


def _keep_single_profile(db: sqlite3.Connection) -> None:
    """Schema 15. Builds of schema 14 that were never released gave each user one profile, in ``users.profile``: it
    becomes their first one, and their role and clients already are the ones it gave."""
    if "profile" not in {f["name"] for f in db.execute("PRAGMA table_info(users)")}:
        return
    for row in db.execute("SELECT name, profile FROM users WHERE profile IS NOT NULL AND profile != ''").fetchall():
        db.execute("UPDATE users SET profiles=? WHERE name=?", (json.dumps([row["profile"]]), row["name"]))


def _repair_field_names(db: sqlite3.Connection) -> None:
    """0.5.0 and 0.6.0 wrote the field names of 0.4.0 into every connection they migrated, and into services that read Cloudflare analytics, which then found no valid record."""
    connections = {
        (f["tenant"], f["id"]): (f["type"], json.loads(f["data"]))
        for f in db.execute("SELECT tenant, id, type, data FROM connections")
    }
    for row in db.execute("SELECT tenant, id, config FROM services").fetchall():
        config = json.loads(row["config"])
        kind, data = connections.get((row["tenant"], config.get("connection")), ("", {}))
        source = dict(config.get("source") or {})
        fields = dict(source.get("fields") or {})
        if kind == "cloudflare":
            fields = {k: v for k, v in fields.items() if _OLD_FIELDS.get(k) != v}
        elif not fields and "fields" in data and source.get("template") in (None, "normalized"):
            # it relied on the names of its connection: they stay only if its query does use them
            query = str(source.get("query", ""))
            if kind == "file" or any(re.search(rf"\b{v}\b", query) for v in _OLD_FIELDS.values()):
                fields = data["fields"]
        if fields != dict(source.get("fields") or {}):
            source.pop("fields", None)
            config["source"] = source | ({"fields": fields} if fields else {})
            if not config["source"]:
                del config["source"]
            db.execute(
                "UPDATE services SET config=? WHERE tenant=? AND id=?",
                (json.dumps(config, ensure_ascii=False), row["tenant"], row["id"]),
            )
    for (tenant, cid), (_, data) in connections.items():
        if data.pop("fields", None) is not None:  # no connection can have them: the web never accepted them
            db.execute(
                "UPDATE connections SET data=? WHERE tenant=? AND id=?",
                (json.dumps(data, ensure_ascii=False), tenant, cid),
            )


def _withdraw_permissions(db: sqlite3.Connection) -> None:
    for row in db.execute("SELECT tenant, id, config FROM services").fetchall():
        config = json.loads(row["config"])
        taken = [k for k in _SERVER_ONLY if config.pop(k, False)]
        if config.get("dual_approval") is False:
            del config["dual_approval"]
            taken.append("dual_approval=false")
        if not taken:
            continue
        # a rule action that blocks is no longer valid without its permission: it goes back to the mildest
        options = config.get("waf_options") or {}
        if options.get("action") in ("block", "DENY"):
            del options["action"]
        name = f"{row['tenant']}/{row['id']}"
        log.warning("%s: %s now has to be granted in the server configuration ([permissions])", name, ", ".join(taken))
        db.execute(
            "UPDATE services SET config=? WHERE tenant=? AND id=?",
            (json.dumps(config, ensure_ascii=False), row["tenant"], row["id"]),
        )
        db.execute(
            "INSERT INTO admin_audit (date,user,action,object,detail) VALUES (?,?,?,?,?)",
            (int(time.time()), "oaw", "change", f"service:{name}", f"moved to the server file={','.join(taken)}"),
        )
