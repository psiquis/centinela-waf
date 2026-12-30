"""Cifras de rendimiento de la 0.4.0 frente a la forma de hacerlo de la 0.3.1, reproducibles.

    .venv/bin/python herramientas/mide.py

Mide tres cosas con datos sintéticos (semilla fija) y orígenes simulados con una espera fija:

1. La línea base: agrupar todas las ventanas de una vez (0.3.1) frente a sumar los agregados por hora.
2. La carga del histórico: una consulta por ventana (0.3.1) frente a tramos de seis horas.
3. Una pasada con varios servicios lentos: uno detrás de otro (0.3.1) frente a cuatro a la vez.

Ocupa menos de 200 MB de disco en una carpeta temporal y tarda uno o dos minutos. Las cifras dependen de la
máquina: sirven para comparar las dos formas, no como promesa de rendimiento.
"""

from __future__ import annotations

import json
import logging
import os
import statistics
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import numpy as np

from centinela.almacen import Almacen
from centinela.config import interpreta
from centinela.fuentes import Fichero
from centinela.modelo import Trafico
from centinela.servicio import Centinela

HORA, DIA = 3_600, 86_400
T = 1_800_000_000 // DIA * DIA + DIA // 2
DIAS, COMBINACIONES, FILAS = 28, 1_500, 200
ESPERA_VENTANA, ESPERA_SERVICIO, SERVICIOS = 0.05, 1.0, 8


def cronometra(f: Callable[[], object], veces: int = 1) -> float:
    tiempos = []
    for _ in range(veces):
        antes = time.perf_counter()
        f()
        tiempos.append(time.perf_counter() - antes)
    return statistics.median(tiempos)


def linea_base(carpeta: Path) -> None:
    r = np.random.default_rng(1)
    combos = [
        (f"j{i % 40}", 64500 + i % 25, f"|Chrome/{i % 30}|", "GET" if i % 5 else "POST", f"/p{i % 97}")
        for i in range(COMBINACIONES)
    ]
    pesos = 1 / np.arange(1, COMBINACIONES + 1)  # pocas combinaciones muy repetidas y una cola larga
    pesos /= pesos.sum()
    bd = Almacen(carpeta / "base.db")
    with bd.transaccion():
        for inicio in range(T - DIAS * DIA, T, 600):
            elegidas = np.unique(r.choice(COMBINACIONES, FILAS, p=pesos))
            filas = [(*combos[i], int(r.integers(1, 20)), 0, 0, 0) for i in elegidas.tolist()]
            bd.guarda_ventana("s", inicio, Trafico.de_filas(filas), "x")

    def antes() -> None:
        q = (
            "SELECT ja4, asn, ua, metodo, ruta, sum(n), sum(e4xx), sum(sondeo), sum(estaticos),"
            " sum(CASE WHEN (? - inicio) % 86400 <= 3600 OR (? - inicio) % 86400 >= 82800 THEN n ELSE 0 END),"
            " sum(CASE WHEN (inicio / 86400) % 2 = 0 THEN n ELSE 0 END),"
            " sum(CASE WHEN (? / 86400 - inicio / 86400) % 7 = 0 THEN n ELSE 0 END)"
            " FROM trafico WHERE servicio=? AND inicio>=? AND inicio<? GROUP BY 1,2,3,4,5"
        )
        filas = bd.bd.execute(q, (T, T, T, "s", T - DIAS * DIA, T)).fetchall()
        Trafico.de_filas([tuple(f)[:9] for f in filas])

    detalle = bd.bd.execute("SELECT count(*) FROM trafico").fetchone()[0]
    horas = bd.bd.execute("SELECT count(*) FROM trafico_hora").fetchone()[0]
    a, b = cronometra(antes, 5), cronometra(lambda: bd.linea_base("s", T, DIAS), 5)
    bd.cierra()
    mb = (carpeta / "base.db").stat().st_size / 1e6
    print(f"línea base, {DIAS} días: {detalle} filas de detalle, {horas} por hora, {mb:.0f} MB con las dos tablas")
    print(f"  0.3.1 {a:.2f} s -> 0.4.0 {b:.2f} s (mediana de 5)")


def con_espera(segundos: float, peticiones: list[int]) -> None:
    """Cada consulta al origen tarda «segundos», como un SIEM de verdad."""
    original = Fichero.__dict__["_original"]

    def lee_rango(self: Fichero, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        peticiones.append(1)
        time.sleep(segundos)
        yield from original(self, desde, hasta, paso)

    Fichero.lee_rango = lee_rango  # type: ignore[method-assign]


def monta(carpeta: Path, nombre: str, servicios: int) -> Centinela:
    ruta = carpeta / "t.jsonl"
    if not ruta.exists():
        with ruta.open("w") as f:
            for t in range(T - 3 * DIA, T + 600, 600):
                for i in range(10):
                    f.write(json.dumps({
                        "tiempo": t, "ip": f"10.0.0.{i}", "asn": 64500, "ja4": "j", "ua": "Chrome/1",
                        "metodo": "GET", "ruta": f"/p{i}", "estado": 200, "n": 5,
                    }) + "\n")  # fmt: skip
    web = {
        "waf": "cloudflare", "retraso_minutos": 0, "min_dias_base": 0, "dias_base": 3,
        "fuente": {"tipo": "fichero", "ruta": str(ruta)},
    }  # fmt: skip
    cfg = {"base_datos": str(carpeta / f"{nombre}.db"), "servicios": {f"web{i}": web for i in range(servicios)}}
    return Centinela(interpreta(cfg), {}, consola=False)


def historico(carpeta: Path) -> None:
    for version, rangos in (("0.3.1", False), ("0.4.0", True)):
        peticiones: list[int] = []
        con_espera(ESPERA_VENTANA, peticiones)
        Fichero.por_rangos = rangos
        c = monta(carpeta, f"historico-{rangos}", 1)
        antes = time.perf_counter()
        cargadas = c.carga_historico(c.cfg.servicios["web0"], 3, T)
        tarda = time.perf_counter() - antes
        c.bd.cierra()
        print(f"  {version}: {cargadas} ventanas, {len(peticiones)} consultas, {tarda:.1f} s")


def pasada(carpeta: Path) -> None:
    for version, hilos in (("0.3.1", 1), ("0.4.0", 4)):
        c = monta(carpeta, f"pasada-{hilos}", SERVICIOS)
        con_espera(0, [])
        for s in c.cfg.servicios.values():
            c.carga_historico(s, 3, T)
        con_espera(ESPERA_SERVICIO, [])
        c.trabajadores = hilos
        antes = time.perf_counter()
        c.ciclo(T + 600)
        tarda = time.perf_counter() - antes
        c.detiene()
        hechos = sum(c.bd.ultima_ventana(n) == T for n in c.cfg.servicios)
        c.bd.cierra()
        print(f"  {version}: {hechos} de {SERVICIOS} servicios al día en {tarda:.1f} s")


def main() -> None:
    logging.disable(logging.WARNING)  # los datos de prueba no llevan una huella JA4 válida y avisarían sin parar
    Fichero._original = Fichero.lee_rango  # type: ignore[attr-defined]
    print(f"{os.cpu_count()} CPU")
    with tempfile.TemporaryDirectory() as temporal:
        carpeta = Path(temporal)
        linea_base(carpeta)
        print(f"carga de 3 días de histórico, origen que tarda {ESPERA_VENTANA * 1000:.0f} ms por consulta:")
        historico(carpeta)
        print(f"una pasada, {SERVICIOS} servicios cuyo origen tarda {ESPERA_SERVICIO:.0f} s:")
        pasada(carpeta)


if __name__ == "__main__":
    main()
