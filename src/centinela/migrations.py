"""Upgrades a database created by an earlier version.

Up to schema 6 (version 0.4.0) tables, columns and stored values were in Spanish. Older databases are
first brought to schema 6, as 0.4.0 did, and from there to the current one.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from collections.abc import Callable
from typing import Any

from centinela import legacy
from centinela.messages import coded, join, msg

log = logging.getLogger("centinela")

# the schema of 0.4.0, only to complete databases that are older than it
_SCHEMA_6 = """
CREATE TABLE IF NOT EXISTS ventanas (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, total INTEGER NOT NULL, decision TEXT NOT NULL,
  norma TEXT NOT NULL DEFAULT '', e5xx INTEGER NOT NULL DEFAULT 0, mitigadas INTEGER NOT NULL DEFAULT 0,
  volumen INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (servicio, inicio)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS trafico (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, metodo TEXT NOT NULL, ruta TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, sondeo INTEGER NOT NULL, estaticos INTEGER NOT NULL,
  PRIMARY KEY (servicio, inicio, ja4, asn, ua, metodo, ruta)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS trafico_hora (
  servicio TEXT NOT NULL, hora INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, metodo TEXT NOT NULL, ruta TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, sondeo INTEGER NOT NULL, estaticos INTEGER NOT NULL,
  PRIMARY KEY (servicio, hora, ja4, asn, ua, metodo, ruta)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS actores (
  id TEXT PRIMARY KEY, servicio TEXT NOT NULL, asn INTEGER NOT NULL, ua TEXT NOT NULL, nota TEXT NOT NULL,
  caduca INTEGER, persona TEXT NOT NULL, creado INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS propuestas (
  id TEXT PRIMARY KEY, servicio TEXT NOT NULL, ventana INTEGER NOT NULL, creada INTEGER NOT NULL,
  ultima INTEGER NOT NULL, veces INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, firma TEXT NOT NULL,
  regla TEXT, datos TEXT NOT NULL, estado TEXT NOT NULL, caduca INTEGER, avisada INTEGER NOT NULL DEFAULT 0,
  aplicada TEXT, cliente TEXT NOT NULL DEFAULT 'local', asignada TEXT, prioridad INTEGER NOT NULL DEFAULT 2,
  recordada INTEGER, recordatorios INTEGER NOT NULL DEFAULT 0, campana TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS auditoria (
  id INTEGER PRIMARY KEY AUTOINCREMENT, propuesta TEXT NOT NULL, fecha INTEGER NOT NULL,
  persona TEXT NOT NULL, accion TEXT NOT NULL, motivo TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS despliegues (
  servicio TEXT NOT NULL, desde INTEGER NOT NULL, hasta INTEGER NOT NULL, persona TEXT NOT NULL, motivo TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clientes (
  id TEXT PRIMARY KEY, nombre TEXT NOT NULL, contacto TEXT NOT NULL, activo INTEGER NOT NULL,
  usar_llm INTEGER NOT NULL, avisos TEXT NOT NULL, creado INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS conexiones (
  cliente TEXT NOT NULL, id TEXT NOT NULL, tipo TEXT NOT NULL, datos TEXT NOT NULL, secreto_env TEXT NOT NULL,
  activo INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (cliente, id));
CREATE TABLE IF NOT EXISTS servicios (
  cliente TEXT NOT NULL, id TEXT NOT NULL, config TEXT NOT NULL, activo INTEGER NOT NULL, creado INTEGER NOT NULL,
  PRIMARY KEY (cliente, id));
CREATE TABLE IF NOT EXISTS usuarios (
  nombre TEXT PRIMARY KEY, clave TEXT NOT NULL, rol TEXT NOT NULL, clientes TEXT NOT NULL, activo INTEGER NOT NULL,
  creado INTEGER NOT NULL, fallos INTEGER NOT NULL DEFAULT 0, bloqueado_hasta INTEGER NOT NULL DEFAULT 0,
  ultimo_fallo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sesiones (
  huella TEXT PRIMARY KEY, usuario TEXT NOT NULL, creada INTEGER NOT NULL, caduca INTEGER NOT NULL,
  ultima INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS notas (
  id INTEGER PRIMARY KEY AUTOINCREMENT, propuesta TEXT NOT NULL, fecha INTEGER NOT NULL, usuario TEXT NOT NULL,
  texto TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auditoria_admin (
  id INTEGER PRIMARY KEY AUTOINCREMENT, fecha INTEGER NOT NULL, usuario TEXT NOT NULL, accion TEXT NOT NULL,
  objeto TEXT NOT NULL, detalle TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entregas (
  propuesta TEXT NOT NULL, canal TEXT NOT NULL, PRIMARY KEY (propuesta, canal));
CREATE TABLE IF NOT EXISTS fallos_aviso (
  cliente TEXT NOT NULL, canal TEXT NOT NULL, fecha INTEGER NOT NULL, error TEXT NOT NULL,
  veces INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (cliente, canal));
CREATE TABLE IF NOT EXISTS ajustes (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS intentos_ventana (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (servicio, inicio))
"""
_OLD_COLUMNS = {
    "ventanas": {
        "norma": "TEXT NOT NULL DEFAULT ''",
        "e5xx": "INTEGER NOT NULL DEFAULT 0",
        "mitigadas": "INTEGER NOT NULL DEFAULT 0",
        "volumen": "INTEGER NOT NULL DEFAULT 0",
    },
    "sesiones": {"ultima": "INTEGER NOT NULL DEFAULT 0"},
    "fallos_aviso": {"veces": "INTEGER NOT NULL DEFAULT 1"},
    "propuestas": {
        "campana": "TEXT NOT NULL DEFAULT ''",
        "recordada": "INTEGER",
        "recordatorios": "INTEGER NOT NULL DEFAULT 0",
        "aplicada": "TEXT",
        "cliente": "TEXT NOT NULL DEFAULT 'local'",
        "asignada": "TEXT",
        "prioridad": "INTEGER NOT NULL DEFAULT 2",
    },
    "conexiones": {"activo": "INTEGER NOT NULL DEFAULT 1"},
    "usuarios": {
        "fallos": "INTEGER NOT NULL DEFAULT 0",
        "bloqueado_hasta": "INTEGER NOT NULL DEFAULT 0",
        "ultimo_fallo": "INTEGER NOT NULL DEFAULT 0",
    },
}

_TABLES = {
    "ventanas": "windows", "trafico": "traffic", "trafico_hora": "traffic_hourly", "actores": "actors",
    "propuestas": "proposals", "auditoria": "audit", "despliegues": "deployments", "clientes": "tenants",
    "conexiones": "connections", "servicios": "services", "usuarios": "users", "sesiones": "sessions",
    "notas": "notes", "auditoria_admin": "admin_audit", "entregas": "deliveries",
    "fallos_aviso": "notification_failures", "ajustes": "settings", "intentos_ventana": "window_attempts",
}  # fmt: skip
_TRAFFIC = "servicio=service ua=ua metodo=method ruta=path sondeo=probing estaticos=static_hits"
_COLUMNS = {
    "windows": "servicio=service inicio=start norma=grouping mitigadas=mitigated volumen=volume",
    "traffic": f"inicio=start {_TRAFFIC}",
    "traffic_hourly": f"hora=hour {_TRAFFIC}",
    "actors": "servicio=service nota=note caduca=expires persona=person creado=created",
    "proposals": (
        "servicio=service ventana=window_start creada=created ultima=last_seen veces=times firma=signature "
        "regla=rule datos=data estado=status caduca=expires avisada=notified aplicada=applied cliente=tenant "
        "asignada=assignee prioridad=priority recordada=reminded recordatorios=reminders campana=campaign"
    ),
    "audit": "propuesta=proposal fecha=date persona=person accion=action motivo=reason",
    "deployments": "servicio=service desde=since hasta=until persona=person motivo=reason",
    "tenants": "nombre=name contacto=contact activo=active usar_llm=use_llm avisos=notifications creado=created",
    "connections": "cliente=tenant tipo=type datos=data secreto_env=secret_env activo=active",
    "services": "cliente=tenant activo=active creado=created",
    "users": (
        "nombre=name clave=password_hash rol=role clientes=tenants activo=active creado=created "
        "fallos=failures bloqueado_hasta=locked_until ultimo_fallo=last_failure"
    ),
    "sessions": "huella=token_hash usuario=user creada=created caduca=expires ultima=last_seen",
    "notes": "propuesta=proposal fecha=date usuario=user texto=text",
    "admin_audit": "fecha=date usuario=user accion=action objeto=object detalle=detail",
    "deliveries": "propuesta=proposal canal=channel",
    "notification_failures": "cliente=tenant canal=channel fecha=date veces=times",
    "settings": "clave=key valor=value",
    "window_attempts": "servicio=service inicio=start",
}


# columns added by schema 8
_SCHEMA_8 = {
    "windows": {"minutes": "INTEGER NOT NULL DEFAULT 0"},
    "proposals": {"approval": "TEXT"},
    "audit": {"detail": "TEXT NOT NULL DEFAULT ''", "prev": "TEXT NOT NULL DEFAULT ''", "hash": "TEXT NOT NULL DEFAULT ''"},
    "admin_audit": {"data": "TEXT NOT NULL DEFAULT ''", "prev": "TEXT NOT NULL DEFAULT ''", "hash": "TEXT NOT NULL DEFAULT ''"},
    "tenants": {"language": "TEXT NOT NULL DEFAULT 'en'"},
}  # fmt: skip
# permissions that from schema 8 only the configuration file of the server can grant
_SERVER_ONLY = ("allow_block", "allow_visitor_impact")
_ACTOR_TERM = 90 * 86_400  # given to the known actors added from the web without an end


def upgrade(db: sqlite3.Connection, version: int) -> None:
    """Leaves a database of an earlier ``version`` with the names of the current schema. In a transaction."""
    if version < 6:
        _to_schema_6(db, version)
    if version < 7:
        _to_english(db)


def upgrade_data(db: sqlite3.Connection) -> None:
    """What schema 8 adds or repairs in a database that already has the current tables. In the same transaction."""
    for table, columns in _SCHEMA_8.items():
        present = {f["name"] for f in db.execute(f"PRAGMA table_info({table})")}
        for column, kind in columns.items():
            if column not in present:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    _repair_field_names(db)
    _withdraw_permissions(db)
    db.execute("UPDATE actors SET expires=? WHERE expires IS NULL", (int(time.time()) + _ACTOR_TERM,))


def _repair_field_names(db: sqlite3.Connection) -> None:
    """0.5.0 and 0.6.0 wrote the Spanish field names of 0.4.0 into every connection they migrated, and into
    services that read Cloudflare analytics, which then found no valid record."""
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
            fields = {k: v for k, v in fields.items() if legacy.SPANISH_FIELDS.get(k) != v}
        elif not fields and "fields" in data and source.get("template") in (None, "normalized"):
            # it relied on the names of its connection: they stay only if its query does use them
            query = str(source.get("query", ""))
            if kind == "file" or any(re.search(rf"\b{v}\b", query) for v in legacy.SPANISH_FIELDS.values()):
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
            (int(time.time()), "centinela", "change", f"service:{name}", f"moved to the server file={','.join(taken)}"),
        )


def _statements(db: sqlite3.Connection, ddl: str) -> None:
    for statement in ddl.split(";"):
        if statement.strip():
            db.execute(statement)


def _to_schema_6(db: sqlite3.Connection, version: int) -> None:
    _statements(db, _SCHEMA_6)
    for table, columns in _OLD_COLUMNS.items():
        present = {f["name"] for f in db.execute(f"PRAGMA table_info({table})")}
        for column, kind in columns.items():
            if column not in present:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    if not db.execute("SELECT 1 FROM trafico_hora LIMIT 1").fetchone():
        db.execute(
            "INSERT INTO trafico_hora SELECT servicio, inicio / 3600 * 3600, ja4, asn, ua, metodo, ruta,"
            " sum(n), sum(e4xx), sum(sondeo), sum(estaticos) FROM trafico GROUP BY 1,2,3,4,5,6,7"
        )


def _rewrite(db: sqlite3.Connection, table: str, column: str, change: Callable[[str], str]) -> None:
    """Applies ``change`` to every value of a column. The names are fixed ones, never input."""
    rows = db.execute(f"SELECT DISTINCT {column} FROM {table} WHERE {column} IS NOT NULL").fetchall()  # noqa: S608
    for (old,) in rows:
        if (new := change(old)) != old:
            db.execute(f"UPDATE {table} SET {column}=? WHERE {column}=?", (new, old))  # noqa: S608


def _in_json(change: Callable[[Any], Any]) -> Callable[[str], str]:
    def apply(text: str) -> str:
        return json.dumps(change(json.loads(text)), ensure_ascii=False)

    return apply


def _keys(data: Any) -> Any:
    if isinstance(data, dict):
        return {legacy.PROPOSAL_DATA.get(k, k): _keys(v) for k, v in data.items()}
    return [_keys(x) for x in data] if isinstance(data, list) else data


def _reason(text: str) -> str:
    """The text of a reason that 0.4.0 wrote, as a message. Anything else stays as it is."""
    if m := legacy.VOLUME_REASON.fullmatch(text):
        kind, path, factor = m[1], m[2] or "", m[3].replace(",", ".")
        if kind == "los fallos en":
            return msg("volume_errors_path", path=path, factor=factor)
        return msg("volume_requests_path", path=path, factor=factor) if path else msg("volume_requests", factor=factor)
    if m := legacy.KNOWN_ACTOR_REASON.fullmatch(text):
        return msg("history_known_actor", note=m[1])
    parts = text.split("; ")
    if all(p in legacy.REASONS for p in parts):
        messages = [msg(legacy.REASONS[p]) for p in parts]
        return messages[0] if len(messages) == 1 else join(*messages)
    return text


def _proposal_data(data: dict[str, Any]) -> dict[str, Any]:
    data = dict(_keys(data))
    if "signals" in data:
        data["signals"] = {legacy.SIGNALS.get(k, k): v for k, v in (data["signals"] or {}).items()}
    for shift in data.get("shifts") or []:
        shift["field"] = legacy.RULE_FIELDS.get(shift.get("field"), shift.get("field"))
    if "ignored" in data:
        data["ignored"] = [legacy.RULE_FIELDS.get(c, c) for c in data["ignored"]]
    if "verdict" in data:
        data["verdict"] = legacy.VERDICTS.get(data["verdict"], data["verdict"])
    if "debate" in data:
        data["debate"] = [[str(_reason(who)), what] for who, what in data["debate"]]
    if "volume" in data:
        kind = data["volume"].get("type")
        data["volume"]["type"] = {"peticiones": "requests", "errores": "errors"}.get(kind, kind)
    if data.get("reason"):
        data |= coded("reason", _reason(data["reason"]))
    return data


def _signature(text: str) -> str:
    if text == "ventana_no_analizada":
        return "window_not_analyzed"
    if text.startswith("volumen:"):
        return "volume:" + text.removeprefix("volumen:")
    if not text.startswith("["):
        return text
    return json.dumps(sorted((legacy.RULE_FIELDS.get(f, f), v) for f, v in json.loads(text)))


def _channel(key: str) -> str:
    scope, _, rest = key.partition(":")
    kind, _, variable = rest.partition(":")
    scope = {"cliente": "tenant"}.get(scope, scope)
    return f"{scope}:{legacy.NOTIFICATION_TYPES.get(kind, kind)}:{variable}" if rest else key


def _object(text: str) -> str:
    kind, sep, name = text.partition(":")
    if kind == "informe" and name == "todos":
        name = "all"
    return f"{legacy.ADMIN_OBJECTS.get(kind, kind)}{sep}{name}"


def _to_english(db: sqlite3.Connection) -> None:
    # triggers and indexes carry the old names: the current ones are created afterwards
    old = db.execute("SELECT type, name FROM sqlite_master WHERE type IN ('trigger','index') AND sql IS NOT NULL")
    for kind, name in old.fetchall():
        db.execute(f"DROP {kind.upper()} {name}")
    for before, after in _TABLES.items():
        db.execute(f"ALTER TABLE {before} RENAME TO {after}")
    for table, columns in _COLUMNS.items():
        for column, name in legacy._pairs(columns).items():
            if column != name:
                db.execute(f"ALTER TABLE {table} RENAME COLUMN {column} TO {name}")

    _rewrite(db, "windows", "decision", lambda v: legacy.DECISIONS.get(v, v))
    _rewrite(db, "proposals", "decision", lambda v: legacy.DECISIONS.get(v, v))
    _rewrite(db, "proposals", "status", lambda v: legacy.STATUSES.get(v, v))
    _rewrite(db, "proposals", "signature", _signature)
    _rewrite(db, "proposals", "rule", _in_json(legacy.rule))
    _rewrite(db, "proposals", "data", _in_json(_proposal_data))
    _rewrite(db, "proposals", "applied", _in_json(_applied))
    _rewrite(db, "audit", "action", lambda v: legacy.HISTORY_ACTIONS.get(v, v))
    _rewrite(db, "audit", "reason", lambda v: str(_reason(v)))
    _rewrite(db, "tenants", "notifications", _in_json(lambda x: [legacy.notification(n) for n in x]))
    _rewrite(db, "connections", "type", lambda v: legacy.SOURCE_TYPES.get(v, v))
    _rewrite(db, "connections", "data", _in_json(legacy.connection))
    _services(db)
    _rewrite(db, "users", "role", lambda v: legacy.ROLES.get(v, v))
    _rewrite(db, "admin_audit", "action", lambda v: legacy.ADMIN_ACTIONS.get(v, v))
    _rewrite(db, "admin_audit", "object", _object)
    _rewrite(db, "admin_audit", "detail", legacy.admin_detail)
    for table in ("deliveries", "notification_failures"):
        _rewrite(db, table, "channel", _channel)
    _rewrite(db, "settings", "key", _setting)


def _services(db: sqlite3.Connection) -> None:
    """The source of a service is read as its connection says: that decides which names its logs use."""
    kinds = {(f["tenant"], f["id"]): f["type"] for f in db.execute("SELECT tenant, id, type FROM connections")}
    for row in db.execute("SELECT tenant, id, config FROM services").fetchall():
        config = json.loads(row["config"])
        connection = config.get("conexion", config.get("connection"))
        new = legacy.service(config, kinds.get((row["tenant"], connection), "cloudflare"))
        db.execute(
            "UPDATE services SET config=? WHERE tenant=? AND id=?",
            (json.dumps(new, ensure_ascii=False), row["tenant"], row["id"]),
        )


def _applied(data: dict[str, Any]) -> dict[str, Any]:
    """Where the rule is in the WAF, so that it can still be removed."""
    names = {"zona": "zone", "desde": "since", "persona": "person", "secreto": "secret", "pendiente": "pending",
             "conjunto": "rule_set", "regla": "rule"}  # fmt: skip
    return {names.get(k, k): v for k, v in data.items()}


def _setting(key: str) -> str:
    if key.startswith("reenvio_"):  # where the audit forwarding got to, per table
        table = key.removeprefix("reenvio_")
        return f"forwarded_{_TABLES.get(table, table)}"
    return legacy.SETTINGS.get(key, key)
