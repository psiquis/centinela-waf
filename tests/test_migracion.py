"""Bases de esquemas anteriores, aperturas a la vez y retención."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from centinela.almacen import ESQUEMA, PENDIENTE, Almacen
from centinela.config import interpreta
from centinela.modelo import Regla

# tal como la creaba la versión 0.2 (commit 980a8d6)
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
  ('0000abcd','tienda',600,700,600,2,'sin_regla','f',NULL,'{"motivo": "x"}','pendiente',NULL,1,NULL);
INSERT INTO auditoria (propuesta,fecha,persona,accion,motivo) VALUES ('0000abcd',700,'ana','nota','');
PRAGMA user_version=2;
"""

# tal como la creaba la versión 0.3.0 (commit 9fc00b8), con datos de cada tabla que ha cambiado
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

DIA = 86_400


def _tablas(a: Almacen) -> dict[str, set[str]]:
    nombres = [f[0] for f in a.bd.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    return {n: {c["name"] for c in a.bd.execute(f"PRAGMA table_info({n})")} for n in nombres}


def _crea(ruta: Path, sql: str) -> None:
    bd = sqlite3.connect(ruta)
    bd.executescript(sql)
    bd.close()


def test_base_de_la_0_2(tmp_path: Path) -> None:
    _crea(tmp_path / "v.db", BASE_0_2)
    a, nueva = Almacen(tmp_path / "v.db"), Almacen(tmp_path / "n.db")
    assert _tablas(a) == _tablas(nueva)
    p = a.propuesta("0000abcd")
    assert (p["cliente"], p["prioridad"], p["asignada"], p["veces"], p["estado"]) == ("local", 2, None, 2, PENDIENTE)
    assert [x["persona"] for x in a.auditoria("0000abcd")] == ["ana"]
    assert a.bd.execute("PRAGMA user_version").fetchone()[0] == ESQUEMA


def test_base_de_la_0_3_0(tmp_path: Path) -> None:
    _crea(tmp_path / "v.db", BASE_0_3_0)
    a, nueva = Almacen(tmp_path / "v.db"), Almacen(tmp_path / "n.db")
    assert _tablas(a) == _tablas(nueva)
    assert a.bd.execute("PRAGMA user_version").fetchone()[0] == ESQUEMA
    p = a.propuesta("0000abcd")
    assert (p["estado"], p["cliente"], p["asignada"], p["veces"]) == ("aprobada", "acme", "ana", 2)
    assert p["aplicada"] == {"zona": "z", "ruleset": "r", "id": "i"}  # la regla puesta se sigue pudiendo retirar
    assert (p["recordada"], p["recordatorios"]) == (None, 0)

    def fila(sql: str) -> tuple[object, ...]:
        return tuple(a.bd.execute(sql).fetchone())

    assert fila("SELECT total, decision, norma FROM ventanas") == (10, "sin_regla", "")
    assert fila("SELECT fallos, ultimo_fallo FROM usuarios") == (3, 0)
    assert fila("SELECT creada, ultima FROM sesiones") == (500, 0)
    assert fila("SELECT error, veces FROM fallos_aviso") == ("sin respuesta", 1)
    assert a.instancia()
    antes = int(a.ajuste("inventario"))
    a.bd.execute("UPDATE conexiones SET activo=0")
    assert int(a.ajuste("inventario")) == antes + 1
    instancia = a.instancia()
    a.cierra()
    assert Almacen(tmp_path / "v.db").instancia() == instancia


def test_base_del_esquema_3_a_medias(tmp_path: Path) -> None:
    """Como quedaba a mitad del desarrollo: esquema 3 sin las tablas ni columnas que llegaron después."""
    ruta = tmp_path / "m.db"
    Almacen(ruta).cierra()
    _crea(
        ruta,
        """
    DROP TABLE auditoria_admin; DROP TABLE entregas; DROP TABLE fallos_aviso; DROP TABLE conexiones;
    CREATE TABLE conexiones (
      cliente TEXT NOT NULL, id TEXT NOT NULL, tipo TEXT NOT NULL, datos TEXT NOT NULL, secreto_env TEXT NOT NULL,
      PRIMARY KEY (cliente, id));
    INSERT INTO conexiones VALUES ('acme','cf','cloudflare','{}','CENT_ACME_CF');
    PRAGMA user_version=3;
    """,
    )
    a = Almacen(ruta)
    assert _tablas(a) == _tablas(Almacen(tmp_path / "n.db"))
    assert a.bd.execute("SELECT activo FROM conexiones").fetchone()[0] == 1
    a.audita_admin("admin", "alta", "cliente:x")
    a.marca_entrega("0000abcd", "c")


def test_abrir_a_la_vez_una_base_nueva(tmp_path: Path) -> None:
    fallos: list[Exception] = []
    for i in range(40):
        ruta, salida = tmp_path / f"{i}.db", threading.Barrier(6)

        def abre(ruta: Path = ruta, salida: threading.Barrier = salida) -> None:
            salida.wait()
            try:
                Almacen(ruta).cierra()
            except sqlite3.Error as e:
                fallos.append(e)

        hilos = [threading.Thread(target=abre) for _ in range(6)]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()
    assert not fallos


def test_retencion(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "r.db")
    ahora = 2_000_000_000
    corte = ahora - 400 * DIA
    regla = Regla.de({"asn": 64500})

    def propuesta(creada: int) -> str:
        pid = a.crea_propuesta("web", creada, "con_regla", "f", regla, {})
        a.bd.execute("UPDATE propuestas SET creada=?, ultima=? WHERE id=?", (creada, creada, pid))
        return pid

    vieja, reciente, con_nota, puesta = (propuesta(t) for t in (corte - 10, corte + 10, corte - 10, corte - 10))
    a.bd.execute("UPDATE propuestas SET aplicada='{}' WHERE id=?", (puesta,))
    for pid in (vieja, reciente):
        a.bd.execute(
            "INSERT INTO auditoria (propuesta,fecha,persona,accion,motivo) VALUES (?,?,'ana','x','')", (pid, corte - 5)
        )
        a.marca_entrega(pid, "canal")
    a.bd.execute("INSERT INTO notas (propuesta,fecha,usuario,texto) VALUES (?,?,'ana','x')", (con_nota, corte + 5))
    for fecha in (corte - 1, corte + 1):
        a.bd.execute(
            "INSERT INTO auditoria_admin (fecha,usuario,accion,objeto,detalle) VALUES (?,'a','b','c','')", (fecha,)
        )
    a.bd.execute("INSERT INTO sesiones VALUES ('h','ana',0,?,0)", (ahora - 1,))

    a.purga_antiguo(corte, ahora)
    assert {p["id"] for p in a.propuestas()} == {reciente, con_nota, puesta}
    assert not a.auditoria(vieja) and not a.entregados(vieja)
    assert a.auditoria(reciente) and a.entregados(reciente) == {"canal"}
    assert [x["fecha"] for x in a.auditoria_admin()] == [corte + 1]
    assert a.bd.execute("SELECT count(*) FROM sesiones").fetchone()[0] == 0


def test_retencion_en_la_configuracion() -> None:
    assert interpreta({"modo": "soc"}).retencion_dias == 400
    assert interpreta({"modo": "soc", "retencion_dias": 30}).retencion_dias == 30
