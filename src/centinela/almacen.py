"""Persistencia en SQLite: histórico agregado, propuestas y auditoría.

No se guardan IP, rutas completas ni User-Agent. Solo cuentas por combinación de campos.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from centinela.errores import CentinelaError
from centinela.modelo import Regla, Trafico

ESQUEMA = 2
DIA = 86_400
PENDIENTE, APROBADA, RECHAZADA, CADUCADA = "pendiente", "aprobada", "rechazada", "caducada"

_DDL = """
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
"""


def _sql_regla(r: Regla) -> tuple[str, list[Any]]:
    """La misma semántica que ``Trafico.condicion``, en SQL y con parámetros."""
    trozos: list[str] = []
    args: list[Any] = []
    for campo, valor in r.condiciones:
        if campo == "ua":
            trozos.append("instr(ua, ?) > 0")
            args.append(f"|{valor}|")
        elif campo == "ruta":
            trozos.append("substr(ruta, 1, ?) = ?")
            args += [len(str(valor)), valor]
        else:
            trozos.append(f"{campo} = ?")  # campo sale de una lista cerrada, validada en Regla.de
            args.append(valor)
    return " AND ".join(trozos), args


class Almacen:
    def __init__(self, ruta: str | Path):
        if str(ruta) != ":memory:":
            Path(ruta).parent.mkdir(parents=True, exist_ok=True)
            # se crea con permisos cerrados: dentro hay reglas y nombres de quien aprueba
            os.close(os.open(ruta, os.O_CREAT | os.O_RDWR, 0o600))
        self.bd = sqlite3.connect(ruta, timeout=30, isolation_level=None)
        self.bd.row_factory = sqlite3.Row
        self.bd.execute("PRAGMA journal_mode=WAL")
        self.bd.execute("PRAGMA synchronous=NORMAL")
        with self.transaccion():
            version = self.bd.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for orden in _DDL.split(";"):
                    if orden.strip():
                        self.bd.execute(orden)
                self.bd.execute(f"PRAGMA user_version={ESQUEMA}")
            elif version == 1:
                self.bd.execute("ALTER TABLE propuestas ADD COLUMN aplicada TEXT")
                self.bd.execute(f"PRAGMA user_version={ESQUEMA}")
            elif version != ESQUEMA:
                raise CentinelaError(f"la base de datos es de otra versión (esquema {version}, se esperaba {ESQUEMA})")

    def cierra(self) -> None:
        self.bd.close()

    @contextmanager
    def transaccion(self) -> Iterator[None]:
        self.bd.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.bd.execute("ROLLBACK")
            raise
        self.bd.execute("COMMIT")

    # --- histórico -----------------------------------------------------------------

    def guarda_ventana(self, servicio: str, inicio: int, t: Trafico, decision: str) -> None:
        """Debe llamarse dentro de una transacción, junto con la propuesta que genere."""
        self.bd.execute("INSERT INTO ventanas VALUES (?,?,?,?)", (servicio, inicio, t.total, decision))
        self.bd.executemany(
            "INSERT INTO trafico VALUES (?,?,?,?,?,?,?,?,?,?,?)", ((servicio, inicio, *f) for f in t.filas())
        )

    def procesadas(self, servicio: str, desde: int, hasta: int) -> set[int]:
        q = "SELECT inicio FROM ventanas WHERE servicio=? AND inicio>=? AND inicio<?"
        return {r[0] for r in self.bd.execute(q, (servicio, desde, hasta))}

    def ultimas_decisiones(self, servicio: str, cuantas: int) -> list[tuple[int, int, str]]:
        """Inicio, peticiones y decisión de las ventanas más recientes, en orden."""
        q = "SELECT inicio, total, decision FROM ventanas WHERE servicio=? ORDER BY inicio DESC LIMIT ?"
        return [(f[0], f[1], f[2]) for f in reversed(self.bd.execute(q, (servicio, cuantas)).fetchall())]

    def ultima_ventana(self, servicio: str) -> int | None:
        fila = self.bd.execute("SELECT max(inicio) FROM ventanas WHERE servicio=?", (servicio,)).fetchone()
        return fila[0] if fila[0] is None else int(fila[0])

    def linea_base(self, servicio: str, inicio: int, dias: int) -> Trafico:
        """Histórico previo a la ventana, sin el tráfico de propuestas que nadie ha rechazado.

        Si no se apartara, un ataque largo acabaría formando parte de lo normal. Cuando una
        persona rechaza la propuesta, ese tráfico vuelve a contar como legítimo.
        """
        donde, args = "", []
        q = "SELECT regla, ventana FROM propuestas WHERE servicio=? AND regla IS NOT NULL AND estado IN (?,?,?)"
        for regla, ventana in self.bd.execute(q, (servicio, PENDIENTE, APROBADA, CADUCADA)).fetchall():
            cond, a = _sql_regla(Regla.de(json.loads(regla)))
            donde += f" AND NOT (inicio >= ? AND {cond})"
            args += [ventana, *a]
        # «donde» solo lleva nombres de columna fijos: los valores van como parámetros
        cuentas = "sum(n), sum(e4xx), sum(sondeo), sum(estaticos)"
        misma_hora = "sum(CASE WHEN (? - inicio) % 86400 <= 3600 OR (? - inicio) % 86400 >= 82800 THEN n ELSE 0 END)"
        consulta = f"SELECT ja4, asn, ua, metodo, ruta, {cuentas}, {misma_hora} FROM trafico WHERE servicio=?"  # noqa: S608
        consulta += f" AND inicio>=? AND inicio<?{donde} GROUP BY 1,2,3,4,5"
        filas = self.bd.execute(
            consulta,
            (inicio, inicio, servicio, inicio - dias * DIA, inicio, *args),
        ).fetchall()
        return Trafico.de_filas([tuple(f) for f in filas])

    def purga(self, antes_de: int) -> None:
        self.bd.execute("DELETE FROM trafico WHERE inicio<?", (antes_de,))
        self.bd.execute("DELETE FROM ventanas WHERE inicio<?", (antes_de,))
        self.bd.execute("DELETE FROM despliegues WHERE hasta<?", (antes_de,))

    # --- propuestas ----------------------------------------------------------------

    def crea_propuesta(
        self, servicio: str, ventana: int, decision: str, firma: str, regla: Regla | None, datos: dict[str, Any]
    ) -> str:
        pid, ahora = secrets.token_hex(4), int(time.time())
        self.bd.execute(
            "INSERT INTO propuestas (id,servicio,ventana,creada,ultima,decision,firma,regla,datos,estado)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (pid, servicio, ventana, ahora, ventana, decision, firma, json.dumps(regla.dic()) if regla else None,
             json.dumps(datos, ensure_ascii=False), PENDIENTE),
        )  # fmt: skip
        return pid

    def propuestas(self, servicio: str | None = None, estado: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM propuestas WHERE 1=1", []
        if servicio:
            q, args = q + " AND servicio=?", [servicio]
        if estado:
            q, args = q + " AND estado=?", [*args, estado]
        return [self._propuesta(f) for f in self.bd.execute(q + " ORDER BY creada DESC, id", args)]

    def propuesta(self, pid: str) -> dict[str, Any]:
        fila = self.bd.execute("SELECT * FROM propuestas WHERE id=?", (pid,)).fetchone()
        if fila is None:
            raise CentinelaError(f"no existe la propuesta {pid}")
        return self._propuesta(fila)

    @staticmethod
    def _propuesta(fila: sqlite3.Row) -> dict[str, Any]:
        p = dict(fila)
        p["regla"] = Regla.de(json.loads(p["regla"])) if p["regla"] else None
        p["datos"] = json.loads(p["datos"])
        p["aplicada"] = json.loads(p["aplicada"]) if p["aplicada"] else None
        return p

    def activas(self, servicio: str) -> list[dict[str, Any]]:
        """Propuestas con regla sobre las que ya se ha avisado y nadie ha rechazado."""
        return [
            p for p in self.propuestas(servicio) if p["regla"] and p["estado"] in (PENDIENTE, APROBADA, CADUCADA)
        ]  # fmt: skip

    def repetida(self, servicio: str, firma: str, desde: int) -> str | None:
        q = "SELECT id FROM propuestas WHERE servicio=? AND firma=? AND ultima>=? ORDER BY ultima DESC LIMIT 1"
        fila = self.bd.execute(q, (servicio, firma, desde)).fetchone()
        return fila[0] if fila else None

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

    def caduca_aprobadas(self, ahora: int) -> list[str]:
        """Pasa a caducadas las reglas aprobadas que han vencido y devuelve sus identificadores."""
        with self.transaccion():
            q = "SELECT id FROM propuestas WHERE estado=? AND caduca<=?"
            ids = [f[0] for f in self.bd.execute(q, (APROBADA, ahora)).fetchall()]
            for pid in ids:
                self.bd.execute("UPDATE propuestas SET estado=?, avisada=0 WHERE id=?", (CADUCADA, pid))
                self.anota(pid, "centinela", CADUCADA, "fin del plazo aprobado")
        return ids

    def marca_aplicada(self, pid: str, donde: dict[str, str] | None) -> None:
        """Recuerda en qué sitio del WAF está la regla, o que ya no está."""
        with self.transaccion():
            self.bd.execute("UPDATE propuestas SET aplicada=? WHERE id=?", (json.dumps(donde) if donde else None, pid))
            self.anota(pid, "centinela", "aplicada" if donde else "retirada", "en el WAF")

    def por_retirar(self) -> list[dict[str, Any]]:
        """Reglas que siguen en el WAF y ya no deberían."""
        q = "SELECT * FROM propuestas WHERE aplicada IS NOT NULL AND estado IN (?,?)"
        return [self._propuesta(f) for f in self.bd.execute(q, (CADUCADA, RECHAZADA))]

    def sin_avisar(self) -> list[dict[str, Any]]:
        return [self._propuesta(f) for f in self.bd.execute("SELECT * FROM propuestas WHERE avisada=0 ORDER BY creada")]

    def marca_avisada(self, pid: str) -> None:
        self.bd.execute("UPDATE propuestas SET avisada=1 WHERE id=?", (pid,))

    # --- despliegues ---------------------------------------------------------------

    def abre_despliegue(self, servicio: str, desde: int, hasta: int, persona: str, motivo: str) -> None:
        self.bd.execute("INSERT INTO despliegues VALUES (?,?,?,?,?)", (servicio, desde, hasta, persona, motivo))

    def en_despliegue(self, servicio: str, desde: int, hasta: int) -> bool:
        q = "SELECT 1 FROM despliegues WHERE servicio=? AND desde<? AND hasta>? LIMIT 1"
        return self.bd.execute(q, (servicio, hasta, desde)).fetchone() is not None
