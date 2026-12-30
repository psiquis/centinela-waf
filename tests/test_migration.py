"""Databases of earlier schemas, simultaneous openings and retention."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from centinela.auth import Auth
from centinela.cli import main
from centinela.config import load, parse_config
from centinela.errors import ConfigError
from centinela.inventory import Inventory, soc_config
from centinela.model import Rule
from centinela.notifications import SIGNAL_LABELS
from centinela.store import APPROVED, PENDING, REJECTED, SCHEMA, Store

# as version 0.2 created it (commit 980a8d6)
BASE_0_2 = """
CREATE TABLE ventanas (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, total INTEGER NOT NULL, decision TEXT NOT NULL,
  PRIMARY KEY (servicio, inicio)) WITHOUT ROWID;
CREATE TABLE trafico (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, metodo TEXT NOT NULL, ruta TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, sondeo INTEGER NOT NULL, estaticos INTEGER NOT NULL,
  PRIMARY KEY (servicio, inicio, ja4, asn, ua, metodo, ruta)) WITHOUT ROWID;
CREATE TABLE propuestas (
  id TEXT PRIMARY KEY, servicio TEXT NOT NULL, ventana INTEGER NOT NULL, creada INTEGER NOT NULL,
  ultima INTEGER NOT NULL, veces INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, firma TEXT NOT NULL,
  regla TEXT, datos TEXT NOT NULL, estado TEXT NOT NULL, caduca INTEGER, avisada INTEGER NOT NULL DEFAULT 0,
  aplicada TEXT);
CREATE INDEX propuestas_estado ON propuestas (servicio, estado);
CREATE TABLE auditoria (
  id INTEGER PRIMARY KEY AUTOINCREMENT, propuesta TEXT NOT NULL, fecha INTEGER NOT NULL,
  persona TEXT NOT NULL, accion TEXT NOT NULL, motivo TEXT NOT NULL);
CREATE TABLE despliegues (
  servicio TEXT NOT NULL, desde INTEGER NOT NULL, hasta INTEGER NOT NULL, persona TEXT NOT NULL, motivo TEXT NOT NULL);
INSERT INTO propuestas VALUES
  ('0000abcd','shop',600,700,600,2,'sin_regla','f',NULL,'{"motivo": "x"}','pendiente',NULL,1,NULL);
INSERT INTO auditoria (propuesta,fecha,persona,accion,motivo) VALUES ('0000abcd',700,'ana','nota','');
PRAGMA user_version=2;
"""

# as version 0.3.0 created it (commit 9fc00b8), with data in every table that has changed
BASE_0_3_0 = (
    """
CREATE TABLE ventanas (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, total INTEGER NOT NULL, decision TEXT NOT NULL,
  PRIMARY KEY (servicio, inicio)) WITHOUT ROWID;
CREATE TABLE trafico (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, metodo TEXT NOT NULL, ruta TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, sondeo INTEGER NOT NULL, estaticos INTEGER NOT NULL,
  PRIMARY KEY (servicio, inicio, ja4, asn, ua, metodo, ruta)) WITHOUT ROWID;
CREATE TABLE propuestas (
  id TEXT PRIMARY KEY, servicio TEXT NOT NULL, ventana INTEGER NOT NULL, creada INTEGER NOT NULL,
  ultima INTEGER NOT NULL, veces INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, firma TEXT NOT NULL,
  regla TEXT, datos TEXT NOT NULL, estado TEXT NOT NULL, caduca INTEGER, avisada INTEGER NOT NULL DEFAULT 0,
  aplicada TEXT, cliente TEXT NOT NULL DEFAULT 'local', asignada TEXT, prioridad INTEGER NOT NULL DEFAULT 2);
CREATE TABLE auditoria (
  id INTEGER PRIMARY KEY AUTOINCREMENT, propuesta TEXT NOT NULL, fecha INTEGER NOT NULL,
  persona TEXT NOT NULL, accion TEXT NOT NULL, motivo TEXT NOT NULL);
CREATE TABLE despliegues (
  servicio TEXT NOT NULL, desde INTEGER NOT NULL, hasta INTEGER NOT NULL, persona TEXT NOT NULL, motivo TEXT NOT NULL);
CREATE TABLE clientes (
  id TEXT PRIMARY KEY, nombre TEXT NOT NULL, contacto TEXT NOT NULL, activo INTEGER NOT NULL,
  usar_llm INTEGER NOT NULL, avisos TEXT NOT NULL, creado INTEGER NOT NULL);
CREATE TABLE conexiones (
  cliente TEXT NOT NULL, id TEXT NOT NULL, tipo TEXT NOT NULL, datos TEXT NOT NULL, secreto_env TEXT NOT NULL,
  activo INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (cliente, id));
CREATE TABLE servicios (
  cliente TEXT NOT NULL, id TEXT NOT NULL, config TEXT NOT NULL, activo INTEGER NOT NULL, creado INTEGER NOT NULL,
  PRIMARY KEY (cliente, id));
CREATE TABLE usuarios (
  nombre TEXT PRIMARY KEY, clave TEXT NOT NULL, rol TEXT NOT NULL, clientes TEXT NOT NULL, activo INTEGER NOT NULL,
  creado INTEGER NOT NULL, fallos INTEGER NOT NULL DEFAULT 0, bloqueado_hasta INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sesiones (
  huella TEXT PRIMARY KEY, usuario TEXT NOT NULL, creada INTEGER NOT NULL, caduca INTEGER NOT NULL);
CREATE TABLE notas (
  id INTEGER PRIMARY KEY AUTOINCREMENT, propuesta TEXT NOT NULL, fecha INTEGER NOT NULL, usuario TEXT NOT NULL,
  texto TEXT NOT NULL);
CREATE TABLE auditoria_admin (
  id INTEGER PRIMARY KEY AUTOINCREMENT, fecha INTEGER NOT NULL, usuario TEXT NOT NULL, accion TEXT NOT NULL,
  objeto TEXT NOT NULL, detalle TEXT NOT NULL);
CREATE TABLE entregas (
  propuesta TEXT NOT NULL, canal TEXT NOT NULL, PRIMARY KEY (propuesta, canal));
CREATE TABLE fallos_aviso (
  cliente TEXT NOT NULL, canal TEXT NOT NULL, fecha INTEGER NOT NULL, error TEXT NOT NULL,
  PRIMARY KEY (cliente, canal));
CREATE INDEX propuestas_estado ON propuestas (servicio, estado);
CREATE INDEX propuestas_cliente ON propuestas (cliente, estado);
CREATE INDEX auditoria_propuesta ON auditoria (propuesta);
CREATE INDEX notas_propuesta ON notas (propuesta);
"""
    + """
INSERT INTO ventanas VALUES ('acme/web',600,10,'sin_regla');
INSERT INTO trafico VALUES ('acme/web',600,'t13',64500,'curl','GET','/',10,0,0,0);
INSERT INTO propuestas VALUES ('0000abcd','acme/web',600,700,600,2,'con_regla','f','{"asn": 64500}','{}','aprobada',
  9000000000,1,'{"zona": "z", "ruleset": "r", "id": "i"}','acme','ana',1);
INSERT INTO usuarios VALUES ('ana','scrypt$x','analista','["acme"]',1,500,3,0);
INSERT INTO sesiones VALUES ('h','ana',500,9000000000);
INSERT INTO fallos_aviso VALUES ('acme','teams',700,'sin respuesta');
INSERT INTO conexiones VALUES ('acme','cf','cloudflare','{}','CENT_ACME_CF',1);
PRAGMA user_version=4;
"""
)

DAY = 86_400


def _tables(a: Store) -> dict[str, set[str]]:
    names = [f[0] for f in a.db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    return {n: {c["name"] for c in a.db.execute(f"PRAGMA table_info({n})")} for n in names}


def _create(path: Path, sql: str) -> None:
    db = sqlite3.connect(path)
    db.executescript(sql)
    db.close()


def test_database_from_0_2(tmp_path: Path) -> None:
    _create(tmp_path / "v.db", BASE_0_2)
    a, new_value = Store(tmp_path / "v.db"), Store(tmp_path / "n.db")
    assert _tables(a) == _tables(new_value)
    p = a.proposal("0000abcd")
    assert (p["tenant"], p["priority"], p["assignee"], p["times"], p["status"]) == ("local", 2, None, 2, PENDING)
    assert [x["person"] for x in a.audit("0000abcd")] == ["ana"]
    assert a.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA


def test_database_from_0_3_0(tmp_path: Path) -> None:
    _create(tmp_path / "v.db", BASE_0_3_0)
    a, new_value = Store(tmp_path / "v.db"), Store(tmp_path / "n.db")
    assert _tables(a) == _tables(new_value)
    assert a.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA
    p = a.proposal("0000abcd")
    assert (p["status"], p["tenant"], p["assignee"], p["times"]) == ("approved", "acme", "ana", 2)
    assert p["applied"] == {"zone": "z", "ruleset": "r", "id": "i"}  # the rule in place can still be withdrawn
    assert (p["reminded"], p["reminders"]) == (None, 0)

    def row(sql: str) -> tuple[object, ...]:
        return tuple(a.db.execute(sql).fetchone())

    assert row("SELECT total, decision, grouping FROM windows") == (10, "alert_without_rule", "")
    assert row("SELECT failures, last_failure FROM users") == (3, 0)
    assert row("SELECT created, last_seen FROM sessions") == (500, 0)
    assert row("SELECT error, times FROM notification_failures") == ("sin respuesta", 1)
    assert a.instance()
    before = int(a.setting("inventory"))
    a.db.execute("UPDATE connections SET active=0")
    assert int(a.setting("inventory")) == before + 1
    instance = a.instance()
    a.close()
    assert Store(tmp_path / "v.db").instance() == instance


def test_half_done_schema_3_database(tmp_path: Path) -> None:
    """As it was halfway through development: schema 3 without the tables and columns that came later."""
    path = tmp_path / "m.db"
    _create(
        path,
        BASE_0_3_0  # noqa: S608
        + """
    DROP TABLE auditoria_admin; DROP TABLE entregas; DROP TABLE fallos_aviso; DROP TABLE conexiones;
    CREATE TABLE conexiones (
      cliente TEXT NOT NULL, id TEXT NOT NULL, tipo TEXT NOT NULL, datos TEXT NOT NULL, secreto_env TEXT NOT NULL,
      PRIMARY KEY (cliente, id));
    INSERT INTO conexiones VALUES ('acme','cf','cloudflare','{}','CENT_ACME_CF');
    PRAGMA user_version=3;
    """,
    )
    a = Store(path)
    assert _tables(a) == _tables(Store(tmp_path / "n.db"))
    assert a.db.execute("SELECT active FROM connections").fetchone()[0] == 1
    a.audit_admin("admin", "add", "tenant:x")
    a.mark_delivered("0000abcd", "c")


def test_opening_a_new_database_concurrently(tmp_path: Path) -> None:
    failures: list[Exception] = []
    for i in range(40):
        path, output = tmp_path / f"{i}.db", threading.Barrier(6)

        def open_one(path: Path = path, output: threading.Barrier = output) -> None:
            output.wait()
            try:
                Store(path).close()
            except sqlite3.Error as e:
                failures.append(e)

        thread_list = [threading.Thread(target=open_one) for _ in range(6)]
        for h in thread_list:
            h.start()
        for h in thread_list:
            h.join()
    assert not failures


def test_retention(tmp_path: Path) -> None:
    a = Store(tmp_path / "r.db")
    now = 2_000_000_000
    cutoff = now - 400 * DAY
    rule = Rule.of({"asn": 64500})

    def proposal(created: int) -> str:
        pid = a.create_proposal("web", created, "with_rule", "f", rule, {})
        a.db.execute("UPDATE proposals SET created=?, last_seen=? WHERE id=?", (created, created, pid))
        return pid

    old, recent, with_note, deployed_rule = (proposal(t) for t in (cutoff - 10, cutoff + 10, cutoff - 10, cutoff - 10))
    a.db.execute("UPDATE proposals SET applied='{}' WHERE id=?", (deployed_rule,))
    for pid in (old, recent):
        a.db.execute(
            "INSERT INTO audit (proposal,date,person,action,reason) VALUES (?,?,'ana','x','')", (pid, cutoff - 5)
        )
        a.mark_delivered(pid, "channel")
    a.db.execute("INSERT INTO notes (proposal,date,user,text) VALUES (?,?,'ana','x')", (with_note, cutoff + 5))
    for date in (cutoff - 1, cutoff + 1):
        a.db.execute("INSERT INTO admin_audit (date,user,action,object,detail) VALUES (?,'a','b','c','')", (date,))
    a.db.execute("INSERT INTO sessions VALUES ('h','ana',0,?,0)", (now - 1,))

    a.purge_old(cutoff, now)
    assert {p["id"] for p in a.proposals()} == {recent, with_note, deployed_rule}
    assert not a.audit(old) and not a.delivered(old)
    assert a.audit(recent) and a.delivered(recent) == {"channel"}
    assert [x["date"] for x in a.admin_audit() if x["action"] != "log_trimmed"] == [cutoff + 1]
    assert a.verify_audit() == []
    assert a.db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0


def test_retention_in_configuration() -> None:
    assert parse_config({"mode": "soc"}).retention_days == 400
    assert parse_config({"mode": "soc", "retention_days": 30}).retention_days == 30


# a database written by 0.4.0 itself, with its demo tenants, three proposals (one applied) and three users
BASE_0_4_0 = Path(__file__).parent / "data" / "base_0_4_0.sql"
ANA_PASSWORD = "fixture password, only for tests"


def test_database_from_0_4_0(tmp_path: Path) -> None:
    _create(tmp_path / "v.db", BASE_0_4_0.read_text())
    a, new_value = Store(tmp_path / "v.db"), Store(tmp_path / "n.db")

    def schema(x: Store) -> set[tuple[str, str]]:
        return {(f["type"], f["name"]) for f in x.db.execute("SELECT type, name FROM sqlite_master")}

    assert _tables(a) == _tables(new_value) and schema(a) == schema(new_value)
    assert a.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA == 8

    proposals = {p["service"]: p for p in a.proposals()}
    applied, rejected, other = proposals["acme/tienda"], proposals["globex/blog"], proposals["acme/clientes"]
    assert (applied["status"], applied["decision"], applied["tenant"]) == (APPROVED, "alert_with_rule", "acme")
    assert (rejected["status"], other["decision"]) == (REJECTED, "alert_without_rule")
    assert applied["rule"] == Rule.of(
        {"asn": 64505, "ja4": "t13d190900_222222222222_eeeeeeeeeeee", "method": "GET", "ua": "Chrome/"}
    )
    assert set(applied["applied"]) >= {"zone", "rule_set", "rule"}
    assert [x["field"] for x in other["data"]["shifts"]][:2] == ["path", "method"]
    assert set(applied["data"]["signals"]) <= set(SIGNAL_LABELS)
    assert {"measurements", "shifts", "signals"} <= set(applied["data"])
    assert [x["action"] for x in a.audit(applied["id"])] == ["approved", "applying", "applied", "assigned"]
    assert str(a.audit(applied["id"])[2]["reason"]) == "in the WAF"
    assert [n["text"] for n in a.notes(applied["id"])] == ["revisado con el cliente"]  # their words, untouched

    auth, inventory = Auth(a), Inventory(a)
    assert {u.name: u.role for u in auth.users()} == {"admin": "admin", "ana": "analyst", "lucia": "read-only"}
    assert auth.log_in("ana", ANA_PASSWORD)
    assert [t["notifications"] for t in inventory.tenants()] == [[{"type": "console"}], []]
    assert [x["note"] for x in a.actors("acme/tienda")] == ["rastreador"]
    assert a.notification_failures("acme")[0]["channel"] == "tenant:teams:CENT_ACME_X"
    assert a.delivered(applied["id"]) == {"global:console:"}
    assert a.instance() == "3bee5a01" and a.setting("forwarded_audit") == "3"
    records = a.admin_audit()
    assert {("add", "tenant:acme"), ("add", "connection:acme/cf"), ("change", "tenant:acme")} <= {
        (x["action"], x["object"]) for x in records
    }
    assert "role=analyst, tenants=acme" in [x["detail"] for x in records]

    cfg = soc_config(parse_config({"mode": "soc", "network": {"allowed": ["127.0.0.1"]}}), a)
    assert sorted(cfg.services) == ["acme/clientes", "acme/tienda", "globex/blog"] and not cfg.errors
    shop = cfg.services["acme/tienda"]
    assert shop.sensitive == ("/login", "/cuenta/reset", "/api/pago") and shop.allow_apply

    # the rule that was in the WAF can still be withdrawn
    a.db.execute("UPDATE proposals SET expires=0 WHERE id=?", (applied["id"],))
    a.expire_approved(1)
    assert [p["id"] for p in a.to_withdraw()] == [applied["id"]]
    a.close()
    new_value.close()


OLD_TOML = """
# a 0.4.0 file
base_datos = "c.db"
caducidad_horas = 12

[servicios.shop]
waf = "aws"
ventana_minutos = 15
rutas_sensibles = ["/login"]
excepciones = [{ ruta = "/health" }]

[servicios.shop.fuente]
tipo = "splunk"
url = "https://splunk.example.com:8089"
secreto_env = "SIEM_SECRETO"
consulta = "search index=waf"

[[avisos]]
tipo = "consola"
"""


def test_migrate_config(tmp_path: Path, capsys: Any) -> None:
    path, old_secrets = tmp_path / "centinela.toml", tmp_path / "secretos.env"
    path.write_text(OLD_TOML)
    old_secrets.write_text("SIEM_SECRETO=not-a-real-value\n")
    with pytest.raises(ConfigError, match="migrate-config"):
        load(path, {})

    assert main(["migrate-config", str(path)]) == 0
    assert str(path) in capsys.readouterr().out
    assert (tmp_path / "centinela.toml.0.4.bak").read_text() == OLD_TOML
    assert not old_secrets.exists()
    assert (tmp_path / "secrets.env").read_text() == "SIEM_SECRET=not-a-real-value\n"

    cfg = load(path, {})
    shop = cfg.services["shop"]
    assert (cfg.expiry_hours, shop.window_minutes, shop.sensitive) == (12, 15, ("/login",))
    assert shop.exceptions == (Rule.of({"path": "/health"}),)
    assert (shop.source["type"], shop.source["secret_env"], shop.source["query"]) == (
        "splunk",
        "SIEM_SECRET",
        "search index=waf",
    )
    assert shop.field_names["method"] == "metodo"  # the logs keep their names
    assert [n["type"] for n in cfg.notifications] == ["console"]


def test_migrate_config_leaves_a_current_file_alone(tmp_path: Path, capsys: Any) -> None:
    path = tmp_path / "c.toml"
    path.write_text('mode = "soc"\n')
    assert main(["migrate-config", str(path)]) == 0
    assert path.read_text() == 'mode = "soc"\n' and not list(tmp_path.glob("*.bak"))
