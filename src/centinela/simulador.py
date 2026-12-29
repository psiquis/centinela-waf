"""Tráfico sintético para la demo, las pruebas y la evaluación.

Los ataques imitan patrones descritos en público por varios fabricantes. No son capturas reales.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import numpy as np

CHROME, SAFARI = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa", "t13d2014h2_a09f3c656075_bbbbbbbbbbbb"
FIREFOX, APP = "t13d1715h2_5b57614c22b0_cccccccccccc", "t13d1312h2_111111111111_dddddddddddd"
APP_NUEVA, GO = "t13d1313h2_555555555555_888888888888", "t13d190900_222222222222_eeeeeeeeeeee"
PROXY, SUELTO = "t13d1812h1_333333333333_ffffffffffff", "t13d1011h2_666666666666_777777777777"
CASA, CENTRO = (64496, 64497, 64498, 64499, 64500), (64505, 64506)
UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"
)
UA_SAFARI = "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15"
UA_FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"
UA_APP = "MiTienda/8.2 okhttp/4.12.0"
CLIENTES = ((CHROME, UA_CHROME), (SAFARI, UA_SAFARI), (FIREFOX, UA_FIREFOX), (APP, UA_APP))

RUTAS = ["/producto/", "/categoria/", "/static/", "/api/", "/docs/"]
SENSIBLES = ["/login", "/cuenta/reset", "/api/pago"]
_WEB = ("/", "/producto/{}", "/categoria/{}", "/static/a{}.js", "/api/buscar", "/login", "/cuenta/reset", "/api/pago",
        "/docs/{}")  # fmt: skip
_PESOS = np.array((0.10, 0.22, 0.13, 0.40, 0.06, 0.03, 0.005, 0.025, 0.03))
_APP = ("/api/catalogo/{}", "/api/buscar", "/api/pago", "/login")
_POST = {"/login", "/cuenta/reset", "/api/pago"}

Evento = dict[str, Any]


def _ev(ip: str, asn: Any, ja4: str, ua: str, metodo: str, ruta: str, estado: Any, hostil: bool) -> Evento:
    return {"ip": ip, "asn": int(asn), "ja4": ja4, "ua": ua, "metodo": metodo, "ruta": ruta, "estado": int(estado),
            "hostil": hostil}  # fmt: skip


def legitimo(r: np.random.Generator, n: int, *, app_nueva: bool = False, campana: bool = False) -> list[Evento]:
    pesos = _PESOS.copy()
    if campana:
        pesos[1] = 0.55
    pesos = pesos / pesos.sum()
    cli = r.choice(4, n, p=(0.45, 0.25, 0.08, 0.22))
    asn = r.choice(CASA, n, p=(0.33, 0.27, 0.2, 0.12, 0.08))
    est = r.choice((200, 304, 301, 404, 403, 500), n, p=(0.82, 0.10, 0.04, 0.028, 0.007, 0.005))
    web, app = r.choice(len(_WEB), n, p=pesos), r.choice(len(_APP), n, p=(0.6, 0.25, 0.05, 0.1))
    ids, ips = r.integers(1, 4 if campana else 900, n), r.integers(0, 40_000, n)
    fuera = []
    for i in range(n):
        ja4, ua = CLIENTES[cli[i]]
        # la app solo habla con la API: ni estáticos ni páginas
        ruta = (_APP[app[i]] if cli[i] == 3 else _WEB[web[i]]).format(ids[i])
        if app_nueva and cli[i] == 3 and r.random() < 0.75:
            ja4, ua = APP_NUEVA, UA_APP.replace("8.2", "9.0")
        fuera.append(_ev(f"c{ips[i]}", asn[i], ja4, ua, "POST" if ruta in _POST else "GET", ruta, est[i], False))
    # el ruido de escáneres de siempre
    for _ in range(max(2, int(n * 0.004))):
        fuera.append(_ev(f"r{r.integers(400)}", r.choice((*CENTRO, 64507)), GO if r.random() < 0.15 else SUELTO,
                         "curl/8.5", "GET", f"/x{r.integers(3000)}", 404, False))  # fmt: skip
    return fuera


def _sondas(r: np.random.Generator, n: int) -> list[tuple[str, int]]:
    elige = r.random(n)
    return [
        (f"/s{r.integers(10**6)}" if e < 0.8 else "/api/buscar" if e < 0.92 else "/login",
         404 if r.random() < 0.85 else 200)
        for e in elige
    ]  # fmt: skip


def _escaner(r: np.random.Generator) -> list[Evento]:
    return [_ev(f"a{r.integers(2)}", CENTRO[0], GO, UA_CHROME, "GET", ruta, e, True)
            for ruta, e in _sondas(r, int(r.integers(500, 1500)))]  # fmt: skip


def _rotatorio(r: np.random.Generator, n: int | None = None) -> list[Evento]:
    n = n or int(r.integers(350, 800))
    return [
        _ev(f"a{r.integers(max(2, n // 2))}", CENTRO[1] if r.random() < 0.35 else r.choice(CASA), PROXY,
            CLIENTES[r.integers(3)][1], "GET", ruta, e, True)
        for ruta, e in _sondas(r, n)
    ]  # fmt: skip


def _reset(r: np.random.Generator) -> list[Evento]:
    return [_ev(f"a{r.integers(1000)}", r.choice(CASA[:2]), PROXY, UA_CHROME, "POST", "/cuenta/reset", 200, True)
            for _ in range(int(r.integers(600, 1400)))]  # fmt: skip


def _documentos(r: np.random.Generator) -> list[Evento]:
    return [_ev(f"a{r.integers(40)}", 64509, GO, UA_CHROME, "GET", f"/docs/{r.integers(10**6)}",
                404 if r.random() < 0.3 else 200, True)
            for _ in range(int(r.integers(2000, 5000)))]  # fmt: skip


def _mimetico(r: np.random.Generator) -> list[Evento]:
    return [_ev(f"a{i}", r.choice(CASA), CHROME, UA_CHROME, "POST", "/login", 401 if r.random() < 0.9 else 200, True)
            for i in range(int(r.integers(400, 900)))]  # fmt: skip


ATAQUES: dict[str, Callable[[np.random.Generator], list[Evento]]] = {
    "escaner": _escaner, "agente_rotatorio": _rotatorio, "abuso_reset": _reset,
    "robo_documentos": _documentos, "mimetico": _mimetico,
}  # fmt: skip
INOCENTES = ("tranquila", "campana", "version_app")


def ventana(escenario: str, semilla: int, *, cuota_ataque: float | None = None) -> list[Evento]:
    """Diez minutos de tráfico. ``cuota_ataque`` fija qué parte de la ventana es hostil."""
    r = np.random.default_rng(semilla)
    n = int(r.integers(1200, 3200))
    if escenario == "campana":
        return legitimo(r, n * 3, campana=True)
    evs = legitimo(r, n, app_nueva=escenario == "version_app")
    if escenario in ATAQUES:
        evs += (
            _rotatorio(r, int(len(evs) * cuota_ataque / (1 - cuota_ataque)))
            if cuota_ataque is not None
            else ATAQUES[escenario](r)
        )
    elif escenario not in INOCENTES:
        raise ValueError(f"escenario desconocido: {escenario}")
    return evs


def semana(
    semilla: int, fin: int, *, dias: int = 7, por_ventana: int = 300, paso: int = 600
) -> list[tuple[int, Evento]]:
    """Histórico normal, con menos tráfico de madrugada."""
    r = np.random.default_rng(semilla)
    fuera = []
    for inicio in range(fin - dias * 86_400, fin, paso):
        hora = inicio % 86_400 / 3_600
        fuera += [(inicio, e) for e in legitimo(r, int(por_ventana * (0.35 if hora < 6 else 1.2)))]
    return fuera
