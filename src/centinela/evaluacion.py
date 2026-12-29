"""Mide el motor completo contra tráfico simulado con semillas que no se usaron al programarlo."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

import numpy as np

from centinela.compiladores import CONDICIONES
from centinela.modelo import ConstructorVentana, Normalizador, Regla, Trafico
from centinela.motor import analiza
from centinela.simulador import ATAQUES, INOCENTES, RUTAS, SENSIBLES, Evento, semana, ventana


def tabla(eventos: list[Evento]) -> Trafico:
    c = ConstructorVentana(Normalizador([*RUTAS, *SENSIBLES], ["MiTienda/"]))
    for e in eventos:
        c.agrega(e)
    return c.trafico()


def base_de(eventos: list[tuple[int, Evento]]) -> Trafico:
    """Línea base como la que sale de la base de datos: agregada y con lo de los días pares aparte."""
    base = tabla([e for _, e in eventos]).agrega()
    pares = tabla([e for t, e in eventos if (t // 86_400) % 2 == 0]).agrega()
    clave = dict(zip((f[:5] for f in pares.filas()), pares.n.tolist(), strict=True))
    base.n_par = np.array([clave.get(f[:5], 0) for f in base.filas()], dtype=np.int64)
    return base


def _cubre(eventos: list[Evento], regla: Regla) -> tuple[float, float]:
    """Parte del tráfico hostil y del legítimo que casa con la regla."""
    m, h = tabla(eventos).mascara(regla), np.array([e["hostil"] for e in eventos])
    return (float(m[h].mean()) if h.any() else 0.0), float(m[~h].mean())


def evalua(waf: str = "cloudflare", repeticiones: int = 60, semilla: int = 900_000) -> dict[str, Any]:
    op: dict[str, Any] = {"admitidas": CONDICIONES[waf], "sensibles": SENSIBLES}
    decisiones: dict[str, Counter[str]] = defaultdict(Counter)
    cobertura, dano = defaultdict(list), defaultdict(list)
    base = Trafico.de_filas([])
    for i in range(repeticiones):
        if i % 10 == 0:
            base = base_de(semana(semilla + i, 7 * 86_400))
        for j, esc in enumerate((*ATAQUES, *INOCENTES)):
            s = semilla + 1_000 + i * 100 + j
            evs = ventana(esc, s)
            res = analiza(tabla(evs), base, **op)
            decisiones[esc][res.decision] += 1
            if res.regla:
                cobertura[esc].append(_cubre(evs, res.regla)[0])
                # el daño se mide en tráfico legítimo que el motor no ha visto
                siguiente = ventana(esc if esc in INOCENTES else "tranquila", s + 50)
                dano[esc].append(_cubre(siguiente, res.regla)[1])
    lentos: dict[float, int] = {}
    for cuota in (0.01, 0.02, 0.03, 0.04, 0.05, 0.10):
        lentos[cuota] = sum(
            analiza(tabla(ventana("agente_rotatorio", semilla + 90_000 + k, cuota_ataque=cuota)), base, **op).regla
            is not None
            for k in range(20)
        )
    return {
        "waf": waf, "repeticiones": repeticiones, "decisiones": {k: dict(v) for k, v in decisiones.items()},
        "cobertura": {k: float(np.mean(v)) for k, v in cobertura.items()},
        "dano_maximo": {k: float(np.max(v)) for k, v in dano.items()},
        "lentos_detectados_de_20": lentos,
    }  # fmt: skip
