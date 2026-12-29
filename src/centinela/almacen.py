"""Persistencia en SQLite: histórico agregado, propuestas y auditoría.

No se guardan IP, rutas completas ni User-Agent. Solo cuentas por combinación de campos.
En modo SOC, además, el inventario y los usuarios. Los secretos nunca: solo el nombre de su variable.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import numpy as np

from centinela.errores import CentinelaError, NoExisteError
from centinela.modelo import Regla, Trafico

ESQUEMA = 5
DIA = 86_400
ESPERA = 30  # segundos que se aguarda a que otra conexión suelte la base
PENDIENTE, APROBADA, RECHAZADA, CADUCADA = "pendiente", "aprobada", "rechazada", "caducada"
ILEGIBLE = "ilegible"  # ventana que no se ha podido leer entera

# Todo lleva IF NOT EXISTS: sirve igual para una base nueva que para completar una de cualquier esquema anterior
_DDL = """
CREATE TABLE IF NOT EXISTS ventanas (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, total INTEGER NOT NULL, decision TEXT NOT NULL,
  norma TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (servicio, inicio)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS trafico (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, metodo TEXT NOT NULL, ruta TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, sondeo INTEGER NOT NULL, estaticos INTEGER NOT NULL,
  PRIMARY KEY (servicio, inicio, ja4, asn, ua, metodo, ruta)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS propuestas (
  id TEXT PRIMARY KEY, servicio TEXT NOT NULL, ventana INTEGER NOT NULL, creada INTEGER NOT NULL,
  ultima INTEGER NOT NULL, veces INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, firma TEXT NOT NULL,
  regla TEXT, datos TEXT NOT NULL, estado TEXT NOT NULL, caduca INTEGER, avisada INTEGER NOT NULL DEFAULT 0,
  aplicada TEXT, cliente TEXT NOT NULL DEFAULT 'local', asignada TEXT, prioridad INTEGER NOT NULL DEFAULT 2,
  recordada INTEGER, recordatorios INTEGER NOT NULL DEFAULT 0);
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
# cada cambio del inventario sube un contador: así el servidor sabe cuándo releerlo sin compararlo entero
_DISPARADORES = tuple(
    f"CREATE TRIGGER IF NOT EXISTS inventario_{tabla}_{operacion.lower()} AFTER {operacion} ON {tabla} BEGIN "  # noqa: S608
    "UPDATE ajustes SET valor = valor + 1 WHERE clave = 'inventario'; END"
    for tabla in ("clientes", "conexiones", "servicios")  # nombres fijos
    for operacion in ("INSERT", "UPDATE", "DELETE")
)
_INDICES = """
CREATE INDEX IF NOT EXISTS propuestas_estado ON propuestas (servicio, estado);
CREATE INDEX IF NOT EXISTS propuestas_cliente ON propuestas (cliente, estado);
CREATE INDEX IF NOT EXISTS auditoria_propuesta ON auditoria (propuesta);
CREATE INDEX IF NOT EXISTS notas_propuesta ON notas (propuesta)
"""
# columnas que se han ido añadiendo a tablas que ya existían
_COLUMNAS_NUEVAS = {
    "ventanas": {"norma": "TEXT NOT NULL DEFAULT ''"},
    "sesiones": {"ultima": "INTEGER NOT NULL DEFAULT 0"},
    "fallos_aviso": {"veces": "INTEGER NOT NULL DEFAULT 1"},
    "propuestas": {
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


def _en(columna: str, valores: Iterable[str]) -> tuple[str, list[str]]:
    """``columna IN (?,...)``. Una lista vacía no deja pasar nada."""
    lista = list(valores)
    return f"{columna} IN ({','.join('?' * len(lista))})", lista


class Almacen:
    def __init__(self, ruta: str | Path, *, compartible: bool = False):
        if str(ruta) != ":memory:":
            Path(ruta).parent.mkdir(parents=True, exist_ok=True)
            # se crea con permisos cerrados: dentro hay reglas y nombres de quien aprueba
            os.close(os.open(ruta, os.O_CREAT | os.O_RDWR, 0o600))
        # «compartible»: la usan varios hilos, pero nunca dos a la vez (lo garantiza quien la presta)
        self.bd = sqlite3.connect(ruta, timeout=ESPERA, isolation_level=None, check_same_thread=not compartible)
        try:
            self.bd.row_factory = sqlite3.Row
            self._pone_wal()
            self.bd.execute("PRAGMA synchronous=NORMAL")
            # sin transacción si no hace falta: es lo primero que hace cada conexión
            if self._version() != ESQUEMA:
                with self.transaccion():
                    self._migra()
        except BaseException:
            self.bd.close()
            raise

    def _pone_wal(self) -> None:
        """Pasar una base a WAL la necesita entera y SQLite no aplica ahí su espera: hay que insistir.

        Sin esto, dos conexiones que abren a la vez una base nueva fallan con «database is locked».
        """
        limite = time.monotonic() + ESPERA
        while True:
            try:
                self.bd.execute("PRAGMA journal_mode=WAL")
                return
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) or time.monotonic() > limite:
                    raise
                time.sleep(0.05)

    def _version(self) -> int:
        return int(self.bd.execute("PRAGMA user_version").fetchone()[0])

    def _migra(self) -> None:
        version = self._version()
        if version == ESQUEMA:
            return
        if not 0 <= version < ESQUEMA:
            raise CentinelaError(f"la base de datos es de otra versión (esquema {version}, se esperaba {ESQUEMA})")
        self._ejecuta(_DDL)
        for tabla, columnas in _COLUMNAS_NUEVAS.items():
            hay = {f["name"] for f in self.bd.execute(f"PRAGMA table_info({tabla})")}
            for columna, tipo in columnas.items():
                if columna not in hay:
                    self.bd.execute(f"ALTER TABLE {tabla} ADD COLUMN {columna} {tipo}")
        self._ejecuta(_INDICES)
        self.bd.execute("INSERT OR IGNORE INTO ajustes VALUES ('inventario', 0)")
        self.bd.execute("INSERT OR IGNORE INTO ajustes VALUES ('instancia', ?)", (secrets.token_hex(4),))
        for disparador in _DISPARADORES:  # llevan «;» dentro: no pasan por «_ejecuta»
            self.bd.execute(disparador)
        self.bd.execute(f"PRAGMA user_version={ESQUEMA}")

    def _ejecuta(self, ddl: str) -> None:
        for orden in ddl.split(";"):
            if orden.strip():
                self.bd.execute(orden)

    def copia(self, destino: str | Path) -> None:
        """Copia coherente en caliente. El destino solo aparece cuando está entero."""
        destino = Path(destino)
        origen = self.bd.execute("PRAGMA database_list").fetchone()["file"]
        if origen and destino.exists() and destino.samefile(origen):
            raise CentinelaError("el destino de la copia es la propia base de datos")
        temporal = None
        try:
            destino.parent.mkdir(parents=True, exist_ok=True)
            fd, temporal = tempfile.mkstemp(dir=destino.parent, prefix=".copia-")  # nace con permisos 600
            os.close(fd)
            otra = sqlite3.connect(temporal)
            try:
                self.bd.backup(otra)
            finally:
                otra.close()
            os.replace(temporal, destino)
        except (OSError, sqlite3.Error) as e:
            if temporal:
                Path(temporal).unlink(missing_ok=True)
            raise CentinelaError(f"no se puede copiar en {destino}: {e}") from e

    def cierra(self) -> None:
        self.bd.close()

    @contextmanager
    def transaccion(self) -> Iterator[None]:
        """Se puede anidar: la de fuera decide, y así un cambio y su auditoría van juntos."""
        if self.bd.in_transaction:
            yield
            return
        self.bd.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.bd.execute("ROLLBACK")
            raise
        self.bd.execute("COMMIT")

    # --- ajustes -------------------------------------------------------------------

    def ajuste(self, clave: str) -> str:
        fila = self.bd.execute("SELECT valor FROM ajustes WHERE clave=?", (clave,)).fetchone()
        return str(fila[0]) if fila else ""

    def instancia(self) -> str:
        """Distingue esta instalación de otra que escriba reglas en la misma zona del WAF."""
        return self.ajuste("instancia")

    # --- histórico -----------------------------------------------------------------

    def guarda_ventana(self, servicio: str, inicio: int, t: Trafico, decision: str, norma: str = "") -> None:
        """Debe llamarse dentro de una transacción, junto con la propuesta que genere.

        ``norma`` identifica cómo se han agrupado las rutas y los User-Agent de esta ventana.
        """
        self.bd.execute(
            "INSERT INTO ventanas (servicio,inicio,total,decision,norma) VALUES (?,?,?,?,?)",
            (servicio, inicio, t.total, decision, norma),
        )
        self.bd.executemany(
            "INSERT INTO trafico VALUES (?,?,?,?,?,?,?,?,?,?,?)", ((servicio, inicio, *f) for f in t.filas())
        )

    def sustituye_ventana(self, servicio: str, inicio: int, t: Trafico, norma: str) -> None:
        """Vuelve a guardar una ventana ya procesada, sin perder qué se decidió."""
        with self.transaccion():
            fila = self.bd.execute(
                "SELECT decision FROM ventanas WHERE servicio=? AND inicio=?", (servicio, inicio)
            ).fetchone()
            self.bd.execute("DELETE FROM ventanas WHERE servicio=? AND inicio=?", (servicio, inicio))
            self.bd.execute("DELETE FROM trafico WHERE servicio=? AND inicio=?", (servicio, inicio))
            self.guarda_ventana(servicio, inicio, t, fila[0] if fila else "historico", norma)

    def sella_norma(self, servicio: str, norma: str) -> None:
        """Las ventanas anteriores al esquema 5 no dicen cómo se agruparon: se da por buena la actual."""
        self.bd.execute("UPDATE ventanas SET norma=? WHERE servicio=? AND norma=''", (norma, servicio))

    def normas(self, servicio: str, desde: int, hasta: int) -> set[str]:
        q = "SELECT DISTINCT norma FROM ventanas WHERE servicio=? AND inicio>=? AND inicio<? AND norma<>''"
        return {f[0] for f in self.bd.execute(q, (servicio, desde, hasta))}

    def desfasadas(self, servicio: str, desde: int, hasta: int, norma: str) -> list[int]:
        """Ventanas agrupadas con otra configuración, de la más reciente a la más antigua."""
        q = "SELECT inicio FROM ventanas WHERE servicio=? AND inicio>=? AND inicio<? AND norma NOT IN ('', ?)"
        return [f[0] for f in self.bd.execute(q + " ORDER BY inicio DESC", (servicio, desde, hasta, norma))]

    def procesadas(self, servicio: str, desde: int, hasta: int) -> set[int]:
        q = "SELECT inicio FROM ventanas WHERE servicio=? AND inicio>=? AND inicio<?"
        return {r[0] for r in self.bd.execute(q, (servicio, desde, hasta))}

    def analizadas(self, servicio: str, desde: int, hasta: int) -> int:
        """Ventanas con datos: las que se dieron por ilegibles no sirven de histórico."""
        q = "SELECT count(*) FROM ventanas WHERE servicio=? AND inicio>=? AND inicio<? AND decision<>?"
        return int(self.bd.execute(q, (servicio, desde, hasta, ILEGIBLE)).fetchone()[0])

    def total_ventana(self, servicio: str, inicio: int) -> int:
        fila = self.bd.execute("SELECT total FROM ventanas WHERE servicio=? AND inicio=?", (servicio, inicio))
        return int((fila.fetchone() or [0])[0])

    def falla_ventana(self, servicio: str, inicio: int) -> int:
        """Cuenta un intento fallido de leer una ventana y devuelve cuántos lleva."""
        with self.transaccion():
            self.bd.execute(
                "INSERT INTO intentos_ventana VALUES (?,?,1) ON CONFLICT (servicio, inicio) DO UPDATE SET n=n+1",
                (servicio, inicio),
            )
            q = "SELECT n FROM intentos_ventana WHERE servicio=? AND inicio=?"
            return int(self.bd.execute(q, (servicio, inicio)).fetchone()[0])

    def ultimas_decisiones(self, servicio: str, cuantas: int) -> list[tuple[int, int, str]]:
        """Inicio, peticiones y decisión de las ventanas más recientes, en orden."""
        q = "SELECT inicio, total, decision FROM ventanas WHERE servicio=? ORDER BY inicio DESC LIMIT ?"
        return [(f[0], f[1], f[2]) for f in reversed(self.bd.execute(q, (servicio, cuantas)).fetchall())]

    def primera_ventana(self, servicio: str) -> int | None:
        fila = self.bd.execute("SELECT min(inicio) FROM ventanas WHERE servicio=?", (servicio,)).fetchone()
        return fila[0] if fila[0] is None else int(fila[0])

    def ultima_ventana(self, servicio: str) -> int | None:
        fila = self.bd.execute("SELECT max(inicio) FROM ventanas WHERE servicio=?", (servicio,)).fetchone()
        return fila[0] if fila[0] is None else int(fila[0])

    def _excluye_reglas(self, servicio: str) -> str:
        """Condición SQL que aparta el tráfico de las reglas vivas.

        Se hace con una función y no con una expresión por regla: con unos cientos de reglas, SQLite
        rechaza el árbol. Las reglas se agrupan por los campos que comparan por igualdad.
        """
        q = (
            "SELECT regla, min(ventana) FROM propuestas WHERE servicio=? AND regla IS NOT NULL"
            " AND estado IN (?,?,?) GROUP BY regla"
        )
        indice: dict[tuple[str, ...], dict[tuple[Any, ...], list[tuple[int, str | None, str | None]]]] = {}
        for texto, desde in self.bd.execute(q, (servicio, PENDIENTE, APROBADA, CADUCADA)).fetchall():
            regla = Regla.de(json.loads(texto)).dic()
            exactos = tuple(c for c in ("ja4", "asn", "metodo") if c in regla)
            token = f"|{regla['ua']}|" if "ua" in regla else None
            prefijo = str(regla["ruta"]) if "ruta" in regla else None
            valores = tuple(regla[c] for c in exactos)
            indice.setdefault(exactos, {}).setdefault(valores, []).append((desde, token, prefijo))
        if not indice:
            return ""

        def excluida(inicio: int, ja4: str, asn: int, ua: str, metodo: str, ruta: str) -> int:
            fila = {"ja4": ja4, "asn": asn, "metodo": metodo}
            for campos, reglas in indice.items():
                for desde, token, prefijo in reglas.get(tuple(fila[c] for c in campos), ()):
                    casa = (token is None or token in ua) and (prefijo is None or ruta.startswith(prefijo))
                    if casa and inicio >= desde:
                        return 1
            return 0

        self.bd.create_function("excluida", 6, excluida)
        return " AND NOT excluida(inicio, ja4, asn, ua, metodo, ruta)"

    def linea_base(self, servicio: str, inicio: int, dias: int, min_dias_semana: int = 14) -> Trafico:
        """Histórico previo a la ventana, sin el tráfico de propuestas que nadie ha rechazado.

        Si no se apartara, un ataque largo acabaría formando parte de lo normal. Cuando una
        persona rechaza la propuesta, ese tráfico vuelve a contar como legítimo. Con cada fila van
        lo de la misma hora, lo de los días pares y, si hay días suficientes, lo del mismo día de la semana.
        """
        desde = inicio - dias * DIA
        donde = self._excluye_reglas(servicio)
        q = "SELECT count(DISTINCT inicio / 86400) FROM ventanas WHERE servicio=? AND inicio>=? AND inicio<?"
        hay_dias = int(self.bd.execute(q, (servicio, desde, inicio)).fetchone()[0])
        # «donde» es un texto fijo: los valores van como parámetros o dentro de la función
        cuentas = "sum(n), sum(e4xx), sum(sondeo), sum(estaticos)"
        misma_hora = "sum(CASE WHEN (? - inicio) % 86400 <= 3600 OR (? - inicio) % 86400 >= 82800 THEN n ELSE 0 END)"
        pares = "sum(CASE WHEN (inicio / 86400) % 2 = 0 THEN n ELSE 0 END)"
        mismo_dia = "sum(CASE WHEN (? / 86400 - inicio / 86400) % 7 = 0 THEN n ELSE 0 END)"
        consulta = (
            f"SELECT ja4, asn, ua, metodo, ruta, {cuentas}, {misma_hora}, {pares}, {mismo_dia}"  # noqa: S608
            f" FROM trafico WHERE servicio=? AND inicio>=? AND inicio<?{donde} GROUP BY 1,2,3,4,5"
        )
        filas = self.bd.execute(consulta, (inicio, inicio, inicio, servicio, desde, inicio)).fetchall()
        base = Trafico.de_filas([tuple(f)[:10] for f in filas])
        base.n_par = np.array([f[10] for f in filas], dtype=np.int64)
        if hay_dias >= min_dias_semana:
            base.n_semana = np.array([f[11] for f in filas], dtype=np.int64)
        return base

    def purga(self, antes_de: int) -> None:
        """Lo que sobra aunque el servicio ya no esté configurado."""
        self.bd.execute("DELETE FROM trafico WHERE inicio<?", (antes_de,))
        self.bd.execute("DELETE FROM ventanas WHERE inicio<?", (antes_de,))
        self.bd.execute("DELETE FROM intentos_ventana WHERE inicio<?", (antes_de,))
        self.bd.execute("DELETE FROM despliegues WHERE hasta<?", (antes_de,))

    def purga_servicio(self, servicio: str, antes_de: int) -> None:
        """Cada servicio conserva su propio histórico: el de uno no decide cuánto guarda otro."""
        for tabla in ("trafico", "ventanas", "intentos_ventana"):
            self.bd.execute(f"DELETE FROM {tabla} WHERE servicio=? AND inicio<?", (servicio, antes_de))  # noqa: S608

    def purga_antiguo(self, antes_de: int, ahora: int) -> None:
        """Retención de lo que crece sin límite: auditoría, alertas cerradas hace tiempo y lo que cuelga de ellas.

        Una alerta se conserva entera mientras algo suyo (detección, decisión o nota) sea reciente, o mientras
        su regla siga en el WAF. La base no puede perder el rastro de una regla que está puesta.
        """
        with self.transaccion():
            self.bd.execute(
                "DELETE FROM propuestas WHERE creada<? AND ultima<? AND aplicada IS NULL"
                " AND id NOT IN (SELECT propuesta FROM auditoria WHERE fecha>=?)"
                " AND id NOT IN (SELECT propuesta FROM notas WHERE fecha>=?)",
                (antes_de, antes_de, antes_de, antes_de),
            )
            for orden in (
                "DELETE FROM auditoria WHERE propuesta NOT IN (SELECT id FROM propuestas)",
                "DELETE FROM notas WHERE propuesta NOT IN (SELECT id FROM propuestas)",
                "DELETE FROM entregas WHERE propuesta NOT IN (SELECT id FROM propuestas)",
            ):
                self.bd.execute(orden)
            self.bd.execute("DELETE FROM auditoria_admin WHERE fecha<?", (antes_de,))
            self.bd.execute("DELETE FROM fallos_aviso WHERE fecha<?", (antes_de,))
            self.bd.execute("DELETE FROM sesiones WHERE caduca<=?", (ahora,))

    # --- propuestas ----------------------------------------------------------------

    def crea_propuesta(
        self,
        servicio: str,
        ventana: int,
        decision: str,
        firma: str,
        regla: Regla | None,
        datos: dict[str, Any],
        *,
        cliente: str = "local",
        prioridad: int = 2,
    ) -> str:
        pid, ahora = secrets.token_hex(4), int(time.time())
        self.bd.execute(
            "INSERT INTO propuestas (id,servicio,ventana,creada,ultima,decision,firma,regla,datos,estado,cliente,"
            "prioridad,recordada) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pid, servicio, ventana, ahora, ventana, decision, firma, json.dumps(regla.dic()) if regla else None,
             json.dumps(datos, ensure_ascii=False), PENDIENTE, cliente, prioridad, ventana),
        )  # fmt: skip
        return pid

    @staticmethod
    def _filtro(
        servicio: str | None, estado: str | None, clientes: Iterable[str] | None, prioridad: int | None = None
    ) -> tuple[str, list[Any]]:
        q, args = " WHERE 1=1", []
        for columna, valor in (("servicio", servicio), ("estado", estado), ("prioridad", prioridad)):
            if valor:
                q += f" AND {columna}=?"
                args.append(valor)
        if clientes is not None:
            cond, valores = _en("cliente", clientes)
            q, args = f"{q} AND {cond}", [*args, *valores]
        return q, args

    def propuestas(
        self, servicio: str | None = None, estado: str | None = None, *, clientes: Iterable[str] | None = None
    ) -> list[dict[str, Any]]:
        """``clientes=None`` no filtra por cliente; una lista vacía no devuelve nada."""
        donde, args = self._filtro(servicio, estado, clientes)
        q = f"SELECT * FROM propuestas{donde} ORDER BY creada DESC, id"  # noqa: S608
        return [self._propuesta(f) for f in self.bd.execute(q, args)]

    def cola(
        self,
        estado: str | None,
        prioridad: int | None,
        clientes: Iterable[str] | None,
        limite: int,
        salto: int = 0,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Una página de la cola, por urgencia, y cuántas hay en total."""
        donde, args = self._filtro(None, estado, clientes, prioridad)
        total = int(self.bd.execute(f"SELECT count(*) FROM propuestas{donde}", args).fetchone()[0])  # noqa: S608
        q = f"SELECT * FROM propuestas{donde} ORDER BY prioridad, ventana DESC, creada DESC, id LIMIT ? OFFSET ?"  # noqa: S608
        return total, [self._propuesta(f) for f in self.bd.execute(q, (*args, limite, salto))]

    def propuesta(self, pid: str, clientes: Iterable[str] | None = None) -> dict[str, Any]:
        """La de un cliente no permitido da el mismo error que una que no existe."""
        q, args = "SELECT * FROM propuestas WHERE id=?", [pid]
        if clientes is not None:
            cond, valores = _en("cliente", clientes)
            q, args = f"{q} AND {cond}", [pid, *valores]
        fila = self.bd.execute(q, args).fetchone()
        if fila is None:
            raise NoExisteError(f"no existe la propuesta {pid}")
        return self._propuesta(fila)

    @staticmethod
    def _propuesta(fila: sqlite3.Row) -> dict[str, Any]:
        p = dict(fila)
        p["regla"] = Regla.de(json.loads(p["regla"])) if p["regla"] else None
        p["datos"] = json.loads(p["datos"])
        p["aplicada"] = json.loads(p["aplicada"]) if p["aplicada"] else None
        return p

    def activas(self, servicio: str, momento: int) -> list[dict[str, Any]]:
        """Reglas pendientes, o aprobadas y todavía vigentes en ``momento``. Las caducadas no: si el ataque
        vuelve, hay que volver a avisar."""
        q = (
            "SELECT * FROM propuestas WHERE servicio=? AND regla IS NOT NULL"
            " AND (estado=? OR (estado=? AND caduca>?)) ORDER BY creada, id"
        )
        return [self._propuesta(f) for f in self.bd.execute(q, (servicio, PENDIENTE, APROBADA, momento))]

    def repetida(self, servicio: str, firma: str, desde: int, momento: int) -> str | None:
        """Una alerta igual y reciente. Una regla que ya ha vencido no silencia nada."""
        q = (
            "SELECT id FROM propuestas WHERE servicio=? AND firma=? AND ultima>=? AND estado<>?"
            " AND (estado<>? OR caduca>?) ORDER BY ultima DESC LIMIT 1"
        )
        fila = self.bd.execute(q, (servicio, firma, desde, CADUCADA, APROBADA, momento)).fetchone()
        return fila[0] if fila else None

    def recuerda(self, pid: str, ventana: int, cada: int) -> bool:
        """Si una alerta pendiente sigue ocurriendo y nadie la ha mirado en ``cada`` segundos, vuelve a avisar."""
        with self.transaccion():
            q = (
                "UPDATE propuestas SET recordada=?, recordatorios=recordatorios+1, avisada=0"
                " WHERE id=? AND estado=? AND ? - coalesce(recordada, ventana) >= ?"
            )
            if not self.bd.execute(q, (ventana, pid, PENDIENTE, ventana, cada)).rowcount:
                return False
            self.bd.execute("DELETE FROM entregas WHERE propuesta=?", (pid,))
            self.anota(pid, "centinela", "recordatorio", "sigue pendiente y el tráfico continúa")
        return True

    def vista_otra_vez(self, pid: str, ventana: int) -> None:
        self.bd.execute("UPDATE propuestas SET veces=veces+1, ultima=max(ultima,?) WHERE id=?", (ventana, pid))

    def revisa(self, pid: str, estado: str, persona: str, motivo: str, caduca: int | None = None) -> None:
        if not persona.strip():
            raise CentinelaError("hace falta indicar quién revisa la propuesta")
        with self.transaccion():
            p = self.propuesta(pid)
            if estado == APROBADA and not p["regla"]:
                raise CentinelaError("esta alerta no tiene regla que aprobar")
            if p["estado"] != PENDIENTE and not (p["estado"] in (APROBADA, CADUCADA) and estado == RECHAZADA):
                raise CentinelaError(f"la propuesta {pid} ya está {p['estado']}")
            self.bd.execute("UPDATE propuestas SET estado=?, caduca=? WHERE id=?", (estado, caduca, pid))
            self.anota(pid, persona.strip(), estado, motivo.strip())

    def anota(self, pid: str, persona: str, accion: str, motivo: str) -> None:
        self.bd.execute(
            "INSERT INTO auditoria (propuesta,fecha,persona,accion,motivo) VALUES (?,?,?,?,?)",
            (pid, int(time.time()), persona, accion, motivo),
        )

    def auditoria(self, pid: str) -> list[dict[str, Any]]:
        return [dict(f) for f in self.bd.execute("SELECT * FROM auditoria WHERE propuesta=? ORDER BY id", (pid,))]

    def historial(
        self, clientes: Iterable[str] | None = None, desde: int = 0, limite: int = -1, salto: int = 0
    ) -> list[dict[str, Any]]:
        """La auditoría de todas las propuestas, con su cliente y servicio, en orden. Con ``limite``, la
        página pedida contando desde lo más reciente."""
        q = "SELECT a.*, p.cliente, p.servicio FROM auditoria a JOIN propuestas p ON p.id=a.propuesta WHERE a.fecha>=?"
        args: list[Any] = [desde]
        if clientes is not None:
            cond, valores = _en("p.cliente", clientes)
            q, args = f"{q} AND {cond}", [desde, *valores]
        filas = self.bd.execute(q + " ORDER BY a.id DESC LIMIT ? OFFSET ?", (*args, limite, salto))
        return [dict(f) for f in filas][::-1]

    def cuenta_historial(self, clientes: Iterable[str] | None = None, desde: int = 0) -> int:
        q = "SELECT count(*) FROM auditoria a JOIN propuestas p ON p.id=a.propuesta WHERE a.fecha>=?"
        args: list[Any] = [desde]
        if clientes is not None:
            cond, valores = _en("p.cliente", clientes)
            q, args = f"{q} AND {cond}", [desde, *valores]
        return int(self.bd.execute(q, args).fetchone()[0])

    def asigna(self, pid: str, usuario: str | None, persona: str) -> None:
        with self.transaccion():
            self.propuesta(pid)
            self.bd.execute("UPDATE propuestas SET asignada=? WHERE id=?", (usuario, pid))
            self.anota(pid, persona, "asignada" if usuario else "sin asignar", usuario or "")

    def anade_nota(self, pid: str, usuario: str, texto: str) -> None:
        with self.transaccion():
            self.propuesta(pid)
            self.bd.execute(
                "INSERT INTO notas (propuesta,fecha,usuario,texto) VALUES (?,?,?,?)",
                (pid, int(time.time()), usuario, texto),
            )

    def notas(self, pid: str) -> list[dict[str, Any]]:
        return [dict(f) for f in self.bd.execute("SELECT * FROM notas WHERE propuesta=? ORDER BY id", (pid,))]

    def caduca_aprobadas(self, ahora: int) -> list[str]:
        """Pasa a caducadas las reglas aprobadas que han vencido y devuelve sus identificadores."""
        with self.transaccion():
            q = "SELECT id FROM propuestas WHERE estado=? AND caduca<=?"
            ids = [f[0] for f in self.bd.execute(q, (APROBADA, ahora)).fetchall()]
            for pid in ids:
                self.bd.execute("UPDATE propuestas SET estado=?, avisada=0 WHERE id=?", (CADUCADA, pid))
                self.bd.execute("DELETE FROM entregas WHERE propuesta=?", (pid,))  # la caducidad es otro aviso
                self.anota(pid, "centinela", CADUCADA, "fin del plazo aprobado")
        return ids

    def apunta_aplicada(self, pid: str, donde: Mapping[str, Any] | None) -> None:
        """Dónde está, o puede estar, la regla en el WAF. Sin anotar nada en el historial."""
        texto = json.dumps(dict(donde), ensure_ascii=False) if donde else None
        self.bd.execute("UPDATE propuestas SET aplicada=? WHERE id=?", (texto, pid))

    def marca_aplicada(
        self, pid: str, donde: Mapping[str, Any] | None, persona: str = "centinela", motivo: str = "en el WAF"
    ) -> None:
        """Recuerda en qué sitio del WAF está la regla, o que ya no está, y quién lo ha hecho."""
        with self.transaccion():
            self.apunta_aplicada(pid, donde)
            self.anota(pid, persona, "aplicada" if donde else "retirada", motivo)

    def con_aplicada(self) -> list[dict[str, Any]]:
        """Todo lo que tiene, o puede tener, una regla en el WAF."""
        return [self._propuesta(f) for f in self.bd.execute("SELECT * FROM propuestas WHERE aplicada IS NOT NULL")]

    def por_retirar(self) -> list[dict[str, Any]]:
        """Reglas que siguen en el WAF y ya no deberían."""
        q = "SELECT * FROM propuestas WHERE aplicada IS NOT NULL AND estado IN (?,?)"
        return [self._propuesta(f) for f in self.bd.execute(q, (CADUCADA, RECHAZADA))]

    def sin_avisar(self) -> list[dict[str, Any]]:
        return [self._propuesta(f) for f in self.bd.execute("SELECT * FROM propuestas WHERE avisada=0 ORDER BY creada")]

    def atascados(self, antes_de: int) -> int:
        """Avisos que llevan demasiado sin poder entregarse."""
        q = "SELECT count(*) FROM propuestas WHERE avisada=0 AND estado<>? AND max(creada, coalesce(caduca, 0))<?"
        return int(self.bd.execute(q, (RECHAZADA, antes_de)).fetchone()[0])

    def marca_avisada(self, pid: str) -> None:
        self.bd.execute("UPDATE propuestas SET avisada=1 WHERE id=?", (pid,))

    def entregados(self, pid: str) -> set[str]:
        return {f[0] for f in self.bd.execute("SELECT canal FROM entregas WHERE propuesta=?", (pid,))}

    def marca_entrega(self, pid: str, canal: str) -> None:
        self.bd.execute("INSERT OR IGNORE INTO entregas VALUES (?,?)", (pid, canal))

    def anota_fallo_aviso(self, cliente: str, canal: str, error: str) -> None:
        q = (
            "INSERT INTO fallos_aviso (cliente,canal,fecha,error,veces) VALUES (?,?,?,?,1)"
            " ON CONFLICT (cliente, canal) DO UPDATE SET fecha=excluded.fecha, error=excluded.error, veces=veces+1"
        )
        self.bd.execute(q, (cliente, canal, int(time.time()), error[:300]))

    def en_espera(self, cliente: str, canal: str, ahora: int) -> bool:
        """El primer fallo se reintenta en la pasada siguiente; después, con espera doble cada vez hasta una hora."""
        q = "SELECT fecha, veces FROM fallos_aviso WHERE cliente=? AND canal=?"
        f = self.bd.execute(q, (cliente, canal)).fetchone()
        return bool(f) and f["veces"] > 1 and ahora < f["fecha"] + min(3_600, 60 * 2 ** min(10, f["veces"] - 2))

    def olvida_esperas(self) -> None:
        """Tras cambiar la configuración de los avisos, lo que fallaba se vuelve a probar ya."""
        self.bd.execute("UPDATE fallos_aviso SET veces=1 WHERE veces>1")

    def quita_fallo_aviso(self, cliente: str, canal: str) -> None:
        self.bd.execute("DELETE FROM fallos_aviso WHERE cliente=? AND canal=?", (cliente, canal))

    def fallos_aviso(self, cliente: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM fallos_aviso WHERE cliente=? ORDER BY canal"
        return [dict(f) for f in self.bd.execute(q, (cliente,))]

    # --- auditoría de administración -----------------------------------------------

    def audita_admin(self, usuario: str, accion: str, objeto: str, detalle: str = "") -> None:
        """Altas, cambios y bajas. ``detalle`` no puede llevar secretos."""
        self.bd.execute(
            "INSERT INTO auditoria_admin (fecha,usuario,accion,objeto,detalle) VALUES (?,?,?,?,?)",
            (int(time.time()), usuario, accion, objeto, detalle[:500]),
        )

    @staticmethod
    def _filtro_admin(desde: int, cliente: str) -> tuple[str, list[Any]]:
        q, args = " FROM auditoria_admin WHERE fecha>=?", list[Any]([desde])
        if cliente:  # lo del propio cliente y lo de sus conexiones y servicios
            inicio = f"{cliente}/"
            q += " AND (objeto=? OR substr(objeto, instr(objeto, ':') + 1, ?) = ?)"
            args += [f"cliente:{cliente}", len(inicio), inicio]
        return q, args

    def auditoria_admin(
        self, desde: int = 0, cliente: str = "", limite: int = -1, salto: int = 0
    ) -> list[dict[str, Any]]:
        donde, args = self._filtro_admin(desde, cliente)
        q = f"SELECT *{donde} ORDER BY id DESC LIMIT ? OFFSET ?"
        return [dict(f) for f in self.bd.execute(q, (*args, limite, salto))][::-1]

    def cuenta_admin(self, desde: int = 0, cliente: str = "") -> int:
        donde, args = self._filtro_admin(desde, cliente)
        return int(self.bd.execute(f"SELECT count(*){donde}", args).fetchone()[0])

    # --- despliegues ---------------------------------------------------------------

    def abre_despliegue(self, servicio: str, desde: int, hasta: int, persona: str, motivo: str) -> None:
        self.bd.execute("INSERT INTO despliegues VALUES (?,?,?,?,?)", (servicio, desde, hasta, persona, motivo))

    def en_despliegue(self, servicio: str, desde: int, hasta: int) -> bool:
        q = "SELECT 1 FROM despliegues WHERE servicio=? AND desde<? AND hasta>? LIMIT 1"
        return self.bd.execute(q, (servicio, hasta, desde)).fetchone() is not None
