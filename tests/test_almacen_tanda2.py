"""Agregados por hora, estados de cierre, actores y migración desde la 0.3.1."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from centinela.almacen import (
    APROBADA,
    CADUCADA,
    CONFIRMADA_FUERA,
    DIA,
    ESQUEMA,
    LEGITIMO,
    PENDIENTE,
    RECHAZADA,
    Almacen,
)
from centinela.errores import CentinelaError, NoExisteError
from centinela.modelo import Regla, Trafico
from tests.test_migracion import BASE_0_2, BASE_0_3_0

T0 = 1_800_000_000 // DIA * DIA

# lo que añadió la 0.3.1 (esquema 5) sobre la 0.3.0
BASE_0_3_1 = BASE_0_3_0.replace(
    "PRAGMA user_version=4;",
    """
ALTER TABLE ventanas ADD COLUMN norma TEXT NOT NULL DEFAULT '';
ALTER TABLE sesiones ADD COLUMN ultima INTEGER NOT NULL DEFAULT 0;
ALTER TABLE fallos_aviso ADD COLUMN veces INTEGER NOT NULL DEFAULT 1;
ALTER TABLE propuestas ADD COLUMN recordada INTEGER;
ALTER TABLE propuestas ADD COLUMN recordatorios INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usuarios ADD COLUMN ultimo_fallo INTEGER NOT NULL DEFAULT 0;
CREATE TABLE ajustes (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
INSERT INTO ajustes VALUES ('inventario', 7);
INSERT INTO ajustes VALUES ('instancia', 'abcd1234');
CREATE TABLE intentos_ventana (
  servicio TEXT NOT NULL, inicio INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (servicio, inicio));
PRAGMA user_version=5;
""",
)


@pytest.mark.parametrize("sql", [BASE_0_2, BASE_0_3_0, BASE_0_3_1], ids=["0.2", "0.3.0", "0.3.1"])
def test_migracion_al_esquema_6(tmp_path: Path, sql: str) -> None:
    bd = sqlite3.connect(tmp_path / "v.db")
    bd.executescript(sql)
    hay_trafico = bd.execute("SELECT coalesce(sum(n),0) FROM trafico").fetchone()[0]
    bd.close()
    a, nueva = Almacen(tmp_path / "v.db"), Almacen(tmp_path / "n.db")

    def tablas(x: Almacen) -> dict[str, set[str]]:
        nombres = [f[0] for f in x.bd.execute("SELECT name FROM sqlite_master WHERE type IN ('table','index')")]
        return {n: {c["name"] for c in x.bd.execute(f"PRAGMA table_info({n})")} for n in nombres}

    assert tablas(a) == tablas(nueva)
    assert ESQUEMA == 6 and a.bd.execute("PRAGMA user_version").fetchone()[0] == 6
    assert a.bd.execute("SELECT coalesce(sum(n),0) FROM trafico_hora").fetchone()[0] == hay_trafico
    p = a.propuesta("0000abcd")
    assert p["campana"] == "" and p["estado"] in (PENDIENTE, APROBADA)
    if sql == BASE_0_3_1:
        assert a.instancia() == "abcd1234"


def _referencia(a: Almacen, servicio: str, inicio: int, dias: int) -> dict[tuple[Any, ...], tuple[int, ...]]:
    """La línea base calculada como en la 0.3.1: agrupando todas las ventanas de una vez."""
    donde = a._excluye_reglas(servicio)
    q = (
        "SELECT ja4, asn, ua, metodo, ruta, sum(n), sum(e4xx), sum(sondeo), sum(estaticos),"  # noqa: S608
        " sum(CASE WHEN (? - inicio) % 86400 <= 3600 OR (? - inicio) % 86400 >= 82800 THEN n ELSE 0 END),"
        " sum(CASE WHEN (inicio / 86400) % 2 = 0 THEN n ELSE 0 END),"
        " sum(CASE WHEN (? / 86400 - inicio / 86400) % 7 = 0 THEN n ELSE 0 END)"
        f" FROM trafico WHERE servicio=? AND inicio>=? AND inicio<?{donde} GROUP BY 1,2,3,4,5"
    )
    filas = a.bd.execute(q, (inicio, inicio, inicio, servicio, inicio - dias * DIA, inicio))
    return {tuple(f[:5]): tuple(f[5:]) for f in filas}


def _como_dic(t: Trafico) -> dict[tuple[Any, ...], tuple[int, ...]]:
    assert t.n_hora is not None and t.n_par is not None and t.n_semana is not None
    extra = zip(t.n_hora.tolist(), t.n_par.tolist(), t.n_semana.tolist(), strict=True)
    return {f[:5]: (*f[5:], *e) for f, e in zip(t.filas(), extra, strict=True)}


def _llena(a: Almacen, dias: int, paso: int = 600) -> None:
    r = np.random.default_rng(3)
    with a.transaccion():
        for inicio in range(T0 - dias * DIA, T0 + DIA, paso):
            filas = {
                (f"j{r.integers(3)}", 64500 + int(r.integers(4)), "|curl/|", "GET", f"/p{r.integers(3)}")
                for _ in range(5)
            }
            a.guarda_ventana("s", inicio, Trafico.de_filas([(*f, int(r.integers(1, 9)), 1, 0, 0) for f in filas]), "x")


def test_la_linea_base_con_agregados_es_la_misma(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "a.db")
    _llena(a, 16)
    # una regla que empieza a mitad de hora y otra apartada desde una hora en punto
    a.crea_propuesta("s", T0 - 2 * DIA + 1_800 + 600, "d", "f", Regla.de({"asn": 64501, "ruta": "/p1"}), {})
    a.crea_propuesta("s", T0 - 5 * DIA, "d", "g", Regla.de({"ua": "curl/", "asn": 64502}), {})
    for inicio in (T0, T0 + 600, T0 + 3_000, T0 + 3_600 * 13 + 1_200):
        for dias in (1, 7, 15):
            assert _como_dic(a.linea_base("s", inicio, dias, 1)) == _referencia(a, "s", inicio, dias), (inicio, dias)


def test_sustituir_y_purgar_mantienen_los_agregados(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "a.db")
    _llena(a, 2)
    a.sustituye_ventana("s", T0 - DIA, Trafico.de_filas([("z", 1, "", "GET", "", 1000, 0, 0, 0)]), "n")
    a.purga_servicio("s", T0 - DIA)
    cuenta = "SELECT coalesce(sum(n),0) FROM {} WHERE servicio='s' AND {}>=?"
    for desde in (T0 - DIA, T0):
        hora = a.bd.execute(cuenta.format("trafico_hora", "hora"), (desde,)).fetchone()[0]
        assert hora == a.bd.execute(cuenta.format("trafico", "inicio"), (desde,)).fetchone()[0]
    assert a.bd.execute("SELECT min(hora) FROM trafico_hora").fetchone()[0] == T0 - DIA


def test_estados_de_cierre(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "a.db")
    regla = Regla.de({"asn": 64500})

    def nueva() -> str:
        return a.crea_propuesta("s", T0, "alerta_con_regla", "f", regla, {})

    for estado in (LEGITIMO, CONFIRMADA_FUERA, RECHAZADA):
        pid = nueva()
        a.revisa(pid, estado, "ana", "")
        assert a.propuesta(pid)["estado"] == estado
        with pytest.raises(CentinelaError, match="ya está"):
            a.revisa(pid, APROBADA, "ana", "")
    pid = nueva()
    a.revisa(pid, APROBADA, "ana", "", T0 + 10)
    a.revisa(pid, CONFIRMADA_FUERA, "ana", "")
    a.bd.execute("UPDATE propuestas SET estado=? WHERE id=?", (CADUCADA, pid))
    a.revisa(pid, LEGITIMO, "ana", "")


def test_solo_lo_legitimo_vuelve_a_la_base(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "a.db")
    fila = Trafico.de_filas([("", 64500, "", "GET", "", 100, 0, 0, 0)])
    with a.transaccion():
        a.guarda_ventana("s", T0, fila, "alerta_con_regla", volumen=True)
    pid = a.crea_propuesta("s", T0, "alerta_con_regla", "f", Regla.de({"asn": 64500}), {})
    assert a.linea_base("s", T0 + 600, 1).total == 0
    a.revisa(pid, CONFIRMADA_FUERA, "ana", "")
    assert a.linea_base("s", T0 + 600, 1).total == 0 and not a.activas("s", T0 + 600)
    a.bd.execute("UPDATE propuestas SET estado=? WHERE id=?", (PENDIENTE, pid))
    a.revisa(pid, LEGITIMO, "ana", "")
    assert a.linea_base("s", T0 + 600, 1).total == 100
    assert a.bd.execute("SELECT volumen FROM ventanas").fetchone()[0] == 0


def test_actores_y_despliegues(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "a.db")
    fijo = a.alta_actor("c/s", 64500, "", "socio", None, "ana")
    a.alta_actor("c/s", 0, "bingbot", "buscador", T0 + 100, "ana")
    assert len(a.actores("c/s", T0)) == 2 and len(a.actores("c/s", T0 + 200)) == 1
    with pytest.raises(NoExisteError):
        a.baja_actor("c/otro", fijo)
    assert a.baja_actor("c/s", fijo)["nota"] == "socio"
    a.abre_despliegue("c/s", T0, T0 + 3600, "ana", "v9")
    (d,) = a.despliegues("c/s", T0 + 1)
    with pytest.raises(NoExisteError):
        a.cierra_despliegue("c/otro", d["id"], T0 + 1)
    a.cierra_despliegue("c/s", d["id"], T0 + 1)
    assert not a.despliegues("c/s", T0 + 1) and not a.en_despliegue("c/s", T0 + 1, T0 + 2)


def test_volumen_anterior_cuenta_las_ventanas_sin_trafico_en_la_ruta(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "a.db")
    with a.transaccion():
        for dia in (1, 2):
            t = Trafico.de_filas([("", 1, "", "POST", "/login" if dia == 1 else "", 50, 9, 0, 0)])
            a.guarda_ventana("s", T0 - dia * DIA, t, "x")
        a.guarda_ventana("s", T0 - 3 * DIA, t, "x", volumen=True)
        a.guarda_ventana("s", T0 - DIA + 7_200, t, "x")  # otra hora
    totales, peticiones, fallos = a.volumen_anterior("s", T0, 7, ["/login"])
    assert (
        sorted(totales) == [50, 50] and sorted(peticiones["/login"]) == [0, 50] and sorted(fallos["/login"]) == [0, 9]
    )
