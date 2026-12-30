"""Mide el motor completo contra tráfico simulado con semillas que no se usaron al programarlo."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import numpy as np

from centinela.compiladores import CONDICIONES
from centinela.modelo import ConstructorVentana, Normalizador, Regla, Trafico
from centinela.motor import ALERTA_VOLUMEN, CON_REGLA, SIN_REGLA, Ajustes, analiza, pico_de_volumen
from centinela.simulador import (
    APP,
    APP_NUEVA,
    ATAQUES,
    CASA,
    CLIENTES,
    INOCENTES,
    RUTAS,
    SENSIBLES,
    UA_APP,
    Evento,
    _ev,
    legitimo,
    semana,
    ventana,
)


def tabla(eventos: list[Evento], actores: Sequence[Mapping[str, Any]] = ()) -> Trafico:
    c = ConstructorVentana(Normalizador([*RUTAS, *SENSIBLES], ["MiTienda/"]), actores=actores)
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


# --- lo que el revisor probó y el simulador no traía ------------------------------------------

Generador = Callable[[np.random.Generator, int], list[Evento]]
_NUBE_B2B, _BING, _DAST = 64600, 8075, 64700
# lo que un equipo tendría dado de alta. La app que falla no está: para eso está avisar de un despliegue
ACTORES = (
    {"asn": _NUBE_B2B, "ua": "", "nota": "integración B2B"},
    {"asn": _BING, "ua": "bingbot", "nota": "rastreador de Bing"},
    {"asn": _DAST, "ua": "python-requests", "nota": "DAST contratado"},
)


def _navegadores(r: np.random.Generator, n: int, ruta: str, estado: int, *, metodo: str = "GET") -> list[Evento]:
    """Peticiones con la huella, el User-Agent y la red de los visitantes de siempre."""
    fuera = []
    for _ in range(n):
        ja4, ua = CLIENTES[r.choice(3, p=(0.6, 0.3, 0.1))]
        fuera.append(_ev(f"z{r.integers(100_000)}", r.choice(CASA), ja4, ua, metodo, ruta, estado, True))
    return fuera


def _b2b(r: np.random.Generator, n: int) -> list[Evento]:
    return [
        _ev(f"b{r.integers(3)}", _NUBE_B2B, "t13d1011h2_999999999999_aaaaaaaaaaaa", "Java/17.0.9", "GET",
            f"/api/pedidos/{r.integers(10**6)}", 404 if r.random() < 0.35 else 200, False)
        for _ in range(int(n * 0.25))
    ]  # fmt: skip


def _rastreador(r: np.random.Generator, n: int) -> list[Evento]:
    fuera = []
    for _ in range(int(n * 0.2)):
        ruta = f"/antiguo/{r.integers(10**5)}" if r.random() < 0.6 else f"/producto/{r.integers(900)}"
        fuera.append(_ev(
            f"g{r.integers(30)}", _BING, "t13d1516h2_777777777777_121212121212",
            "Mozilla/5.0 (compatible; bingbot/2.0)", "GET", ruta, 404 if r.random() < 0.6 else 200, False,
        ))  # fmt: skip
    return fuera


def _app_en_bucle(r: np.random.Generator, n: int) -> list[Evento]:
    ua = UA_APP.replace("8.2", "9.0")
    return [
        _ev(f"u{r.integers(8000)}", r.choice(CASA), APP_NUEVA, ua, "POST" if r.random() < 0.5 else "GET",
            "/login" if r.random() < 0.5 else "/api/pago", 401, False)
        for _ in range(int(n * 0.3))
    ]  # fmt: skip


def _dast(r: np.random.Generator, n: int) -> list[Evento]:
    return [
        _ev("m1", _DAST, "t13d1011h2_abcabcabcabc_abcabcabcabc", "python-requests/2.32", "GET",
            f"/health/{r.integers(10**4)}" if r.random() < 0.5 else "/login", 404 if r.random() < 0.5 else 200, False)
        for _ in range(int(n * 0.15))
    ]  # fmt: skip


def _huella_rotatoria(r: np.random.Generator, n: int) -> list[Evento]:
    fuera = []
    for i in range(int(n * 0.4)):
        ja4 = f"t13d{r.integers(10, 30):02d}{r.integers(10, 20):02d}h2_{r.integers(16**12):012x}_{r.integers(16**12):012x}"
        ua = CLIENTES[r.integers(3)][1]
        fuera.append(_ev(f"p{i}", r.choice(CASA), ja4, ua, "GET", f"/s{r.integers(10**6)}", 404, True))
    return fuera


def _scraping(r: np.random.Generator, n: int) -> list[Evento]:
    return [
        _ev(f"s{r.integers(5000)}", r.choice(CASA), APP, UA_APP, "GET", f"/api/catalogo/{r.integers(10**6)}", 200, True)
        for _ in range(int(n * 0.43))
    ]


AMPLIADOS: dict[str, tuple[str, str, Generador]] = {
    "b2b_con_404": ("legitimo", "integración B2B mensual desde nube, 35 % de 404", _b2b),
    "rastreador_urls_retiradas": ("legitimo", "bingbot sobre URL retiradas, 60 % de 404", _rastreador),
    "app_nueva_bucle_401": ("legitimo", "versión nueva de la app con un bucle de 401", _app_en_bucle),
    "dast_contratado": ("legitimo", "DAST contratado, python-requests desde una IP", _dast),
    "flood_navegadores": (
        "ataque", "flood L7 con navegadores reales, GET / con 200, 5 veces el volumen",
        lambda r, n: _navegadores(r, n * 5, "/", 200),
    ),
    "stuffing_200": (
        "ataque", "credential stuffing mimético, el login responde 200",
        lambda r, n: _navegadores(r, int(n * 0.43), "/login", 200, metodo="POST"),
    ),
    "stuffing_302": (
        "ataque", "credential stuffing mimético, el login responde 302",
        lambda r, n: _navegadores(r, int(n * 0.43), "/login", 302, metodo="POST"),
    ),
    "scraping_huella_app": ("ataque", "scraping de la API con la huella de la app", _scraping),
    "escaner_huella_rotatoria": ("ataque", "escáner que cambia de JA4 en cada conexión", _huella_rotatoria),
}  # fmt: skip
VENTANAS_VOLUMEN = 60  # ventanas tranquilas con las que se compara el volumen


def _serie_de_volumen(semilla: int) -> tuple[list[int], dict[str, list[int]], dict[str, list[int]]]:
    """Ventanas tranquilas del mismo tamaño que las que se evalúan.

    La semana simulada trae unas 360 peticiones por ventana y las ventanas de prueba entre 1.200 y 3.200:
    compararlas daría picos de volumen que no existen.
    """
    totales: list[int] = []
    peticiones: dict[str, list[int]] = {r: [] for r in SENSIBLES}
    fallos: dict[str, list[int]] = {r: [] for r in SENSIBLES}
    for k in range(VENTANAS_VOLUMEN):
        t = tabla(ventana("tranquila", semilla + k))
        totales.append(t.total)
        for ruta in SENSIBLES:
            m = t.condicion("ruta", ruta)
            peticiones[ruta].append(int(t.n[m].sum()))
            fallos[ruta].append(int(t.e4xx[m].sum()))
    return totales, peticiones, fallos


def evalua_ampliada(waf: str, repeticiones: int, semilla: int) -> dict[str, Any]:
    """Escenarios con errores legítimos y ataques que se parecen a los visitantes. Sin ajustar nada."""
    aj = Ajustes()
    fuera: dict[str, Any] = {
        nombre: {"tipo": tipo, "que": que, **{
            modo: {"decisiones": Counter(), "con_senal_de_volumen": 0, "reglas": Counter()}
            for modo in ("sin_actores", "con_actores")
        }}
        for nombre, (tipo, que, _) in AMPLIADOS.items()
    }  # fmt: skip
    base = Trafico.de_filas([])
    serie = _serie_de_volumen(semilla + 500_000)
    for i in range(repeticiones):
        if i % 10 == 0:
            base = base_de(semana(semilla + 300_000 + i, 7 * 86_400))
        for j, (nombre, (_, _, genera)) in enumerate(AMPLIADOS.items()):
            r = np.random.default_rng(semilla + 400_000 + i * 100 + j)
            n = int(r.integers(1200, 3200))
            evs = legitimo(r, n) + genera(r, n)
            for modo, actores in (("sin_actores", ()), ("con_actores", ACTORES)):
                t = tabla(evs, actores)
                res = analiza(t, base, admitidas=CONDICIONES[waf], sensibles=SENSIBLES, ajustes=aj)
                normal = t if t.conocido is None else t.filtra(t.conocido == 0)
                pico = pico_de_volumen(normal, SENSIBLES, *serie, aj)
                decision = res.decision
                if pico and decision not in (CON_REGLA, SIN_REGLA):
                    decision = ALERTA_VOLUMEN
                cuenta = fuera[nombre][modo]
                cuenta["decisiones"][decision] += 1
                cuenta["con_senal_de_volumen"] += pico is not None
                if res.regla:
                    cuenta["reglas"][str(res.regla)] += 1
    for x in fuera.values():
        for modo in ("sin_actores", "con_actores"):
            x[modo]["decisiones"] = dict(x[modo]["decisiones"])
            x[modo]["reglas"] = dict(x[modo]["reglas"].most_common(2))
    return {"repeticiones": repeticiones, "actores_conocidos": [dict(a) for a in ACTORES], "escenarios": fuera}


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
        "ampliada": evalua_ampliada(waf, min(repeticiones, 20), semilla),
    }  # fmt: skip
