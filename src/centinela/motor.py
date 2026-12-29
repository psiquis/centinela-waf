"""Detección, construcción de la regla, prueba contra el histórico y abstención.

Aquí no participa ningún LLM. Con los mismos datos, el resultado es siempre el mismo.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from centinela.modelo import CAMPOS, Regla, Trafico

SIN_ALERTA = "sin_alerta"
SIN_HOSTILIDAD = "cambio_sin_hostilidad"
SIN_REGLA = "alerta_sin_regla"
CON_REGLA = "alerta_con_regla"
BASE_INSUFICIENTE = "base_insuficiente"

# «muchas_rutas» y «sin_estaticos» solo indican automatización: cualquier cliente de una API las
# cumple, también la versión nueva de tu app. Hace falta al menos una de estas otras.
HOSTILES = ("errores", "sondeo", "puerta_sensible")


@dataclass(frozen=True)
class Ajustes:
    """Umbrales. Los valores por defecto son los que se han evaluado."""

    max_colateral: float = 0.001  # límite superior de Wilson sobre el histórico
    min_cobertura: float = 0.50  # parte del exceso que debe explicar la regla
    min_efecto: float = 0.35  # h de Cohen para considerar algo un salto
    min_cuota: float = 0.03  # cuota mínima del tráfico de la ventana
    min_peticiones: int = 50
    min_senales: int = 2
    min_base: int = 10_000  # peticiones de histórico por debajo de las cuales no se opina


@dataclass(frozen=True)
class Salto:
    campo: str
    valor: str | int
    antes: float
    ahora: float
    efecto: float


@dataclass
class Resultado:
    decision: str
    saltos: list[Salto] = field(default_factory=list)
    senales: dict[str, bool] = field(default_factory=dict)
    medidas: dict[str, Any] = field(default_factory=dict)
    regla: Regla | None = None
    cobertura: float = 0.0
    casan: int = 0
    colateral: float = 0.0
    colateral_sup: float = 0.0
    motivo: str = ""


@dataclass
class _Candidata:
    condiciones: dict[str, str | int]
    casan: int
    exceso: float
    colateral: float
    colateral_sup: float
    toca_excepcion: bool
    cobertura: float = 0.0


def wilson_sup(k: int, n: int, z: float = 1.96) -> float:
    """Límite superior del intervalo de Wilson para k éxitos en n intentos."""
    if n <= 0:
        return 1.0
    p = k / n
    centro = p + z * z / (2 * n)
    margen = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (centro + margen) / (1 + z * z / n))


def h_cohen(p1: float, p0: float) -> float:
    """Tamaño del efecto entre dos proporciones."""
    return 2 * math.asin(math.sqrt(min(1.0, max(0.0, p1)))) - 2 * math.asin(math.sqrt(min(1.0, max(0.0, p0))))


def _valores(t: Trafico, campo: str) -> list[str | int]:
    """Valores utilizables en una regla que aparecen en la tabla."""
    vistos = set(getattr(t, campo).tolist())
    if campo == "ua":
        return sorted({tok for grupo in vistos for tok in grupo.strip("|").split("|") if tok})
    return sorted(v for v in vistos if v)


def _cuota(t: Trafico, campo: str, valor: str | int, por_hora: bool = False) -> float:
    pesos = t.n_hora if por_hora and t.n_hora is not None else t.n
    total = int(pesos.sum())
    return float(pesos[t.condicion(campo, valor)].sum()) / total if total else 0.0


def saltos(vent: Trafico, base: Trafico, aj: Ajustes) -> list[Salto]:
    """Valores cuya cuota sube con claridad frente a la semana y frente a la misma hora del día."""
    hay_hora = base.n_hora is not None and int(base.n_hora.sum()) >= 2_000
    fuera = []
    for campo in CAMPOS:
        for valor in _valores(vent, campo):
            ahora = _cuota(vent, campo, valor)
            if ahora < aj.min_cuota:
                continue
            antes = _cuota(base, campo, valor)
            if hay_hora:
                antes = max(antes, _cuota(base, campo, valor, por_hora=True))
            efecto = h_cohen(ahora, antes)
            if efecto >= aj.min_efecto:
                fuera.append(Salto(campo, valor, antes, ahora, efecto))
    return sorted(fuera, key=lambda s: (-s.efecto, s.campo, str(s.valor)))


def _senales(
    vent: Trafico, base: Trafico, foco: dict[str, str | int], sensibles: Iterable[str]
) -> tuple[dict[str, bool], dict[str, Any]]:
    """Comportamiento del grupo sospechoso. Son números, no textos que pueda escribir el atacante."""
    g = vent.filtra(vent.mascara(foco))
    n, nb = g.total, base.total
    p4, b4 = g.e4xx.sum() / n, base.e4xx.sum() / nb
    ps, bs = g.sondeo.sum() / n, base.sondeo.sum() / nb
    rutas = len(set(g.ruta_completa.tolist())) if g.ruta_completa is not None else 0
    por_ip: dict[str, int] = {}
    if g.ip is not None:
        for ip, k in zip(g.ip.tolist(), g.n.tolist(), strict=True):
            por_ip[ip] = por_ip.get(ip, 0) + k
    clientes, mayor = len(por_ip), max(por_ip.values(), default=0)
    puerta: str = ""
    cuota = 0.0
    for r in sensibles:
        esta = _cuota(g, "ruta", r)
        if esta > cuota:
            puerta, cuota = r, esta
    # Los estáticos se miran en todo lo que hace ese cliente, sin filtrar por ruta ni método.
    # Con el grupo ya filtrado por ruta, la señal saltaría siempre.
    identidad = {c: v for c, v in foco.items() if c not in ("ruta", "metodo")}
    quien = vent.filtra(vent.mascara(identidad))
    est = quien.estaticos.sum() / quien.total
    base_est = base.estaticos.sum() / nb
    senales = {
        "errores": bool(p4 > max(0.25, 4 * b4)),
        "muchas_rutas": bool(n >= 100 and rutas / n > 0.5),
        "sondeo": bool(ps > max(0.05, 4 * bs)),
        "puerta_sensible": bool(puerta and cuota > 0.8 and h_cohen(cuota, _cuota(base, "ruta", puerta)) > 1.2),
        "sin_estaticos": bool(identidad and quien.total >= 100 and base_est >= 0.10 and est < 0.02),
    }
    medidas: dict[str, Any] = {
        "peticiones": n, "clientes": clientes, "pct_cliente_mayor": round(100 * mayor / n, 1), "rutas_distintas": rutas,
        "pct_4xx": round(100 * float(p4), 1), "pct_sondeo": round(100 * float(ps), 1),
        "pct_estaticos": round(100 * float(est), 1),
    }  # fmt: skip
    if senales["puerta_sensible"]:
        medidas["puerta"] = puerta
    return senales, medidas


def _candidatas(
    vent: Trafico, base: Trafico, sal: list[Salto], excepciones: list[Regla], aj: Ajustes
) -> list[_Candidata]:
    valores: dict[str, list[str | int]] = {c: [] for c in CAMPOS}
    for s in sal:
        if len(valores[s.campo]) < 4:
            valores[s.campo].append(s.valor)
    for campo in CAMPOS:  # el valor dominante permite afinar una regla aunque no haya saltado
        todos = _valores(vent, campo)
        if todos:
            top = max(todos, key=lambda v: _cuota(vent, campo, v))
            if top not in valores[campo]:
                valores[campo].append(top)
    saltan = {(s.campo, s.valor) for s in sal}
    nv, nb = vent.total, base.total
    exc_v = [vent.mascara(r) for r in excepciones]
    exc_b = [base.mascara(r) for r in excepciones]
    fuera = []
    for tam in range(1, len(CAMPOS) + 1):
        for campos in itertools.combinations(CAMPOS, tam):
            for combo in itertools.product(*(valores[c] for c in campos)):
                cond = dict(zip(campos, combo, strict=True))
                if saltan.isdisjoint(cond.items()):
                    continue
                mv = vent.mascara(cond)
                k = int(vent.n[mv].sum())
                if k < aj.min_peticiones:
                    continue
                mb = base.mascara(cond)
                kb = int(base.n[mb].sum())
                toca = any((mv & e).any() for e in exc_v) or any((mb & e).any() for e in exc_b)
                fuera.append(_Candidata(cond, k, k - kb / nb * nv, kb / nb, wilson_sup(kb, nb), toca))
    mayor = max((c.exceso for c in fuera), default=0.0)
    for c in fuera:
        c.cobertura = c.exceso / mayor if mayor > 0 else 0.0
    return fuera


def analiza(
    ventana: Trafico,
    base: Trafico,
    *,
    admitidas: Iterable[str] = CAMPOS,
    sensibles: Iterable[str] = (),
    excepciones: Iterable[Regla] = (),
    ajustes: Ajustes | None = None,
) -> Resultado:
    """Decide sobre una ventana.

    ``admitidas`` son las condiciones que el WAF de destino expresa con exactitud. Las demás
    sirven para detectar, pero nunca entran en la regla: así no hay que recortarla después.
    """
    aj = ajustes or Ajustes()
    admite, exc = set(admitidas), list(excepciones)
    if base.total < aj.min_base:
        return Resultado(BASE_INSUFICIENTE, motivo=f"histórico de {base.total} peticiones, hacen falta {aj.min_base}")
    if exc and len(ventana.n):
        fuera = ventana.mascara(exc[0])
        for r in exc[1:]:
            fuera = fuera | ventana.mascara(r)
        # lo exceptuado no dispara alertas, pero sí cuenta para no tocarlo
        sospechosa = ventana.filtra(~fuera)
    else:
        sospechosa = ventana
    if sospechosa.total < aj.min_peticiones:
        return Resultado(SIN_ALERTA, motivo="tráfico insuficiente en la ventana")
    vent = sospechosa.agrega()
    sal = saltos(vent, base, aj)
    cand = _candidatas(vent, base, sal, exc, aj) if sal else []
    cand = [c for c in cand if c.exceso > 0]
    if not cand:
        return Resultado(SIN_ALERTA, saltos=sal)
    foco = max(cand, key=lambda c: (c.exceso / math.sqrt(c.casan), len(c.condiciones)))
    senales, medidas = _senales(sospechosa, base, foco.condiciones, sensibles)
    res = Resultado(SIN_HOSTILIDAD, saltos=sal, senales=senales, medidas=medidas)
    if sum(senales.values()) < aj.min_senales or not any(senales[k] for k in HOSTILES):
        res.motivo = "el tráfico ha cambiado, pero no se comporta como un ataque"
        return res
    res.decision = SIN_REGLA
    expresables = [c for c in cand if set(c.condiciones) <= admite]
    seguras = [
        c for c in expresables
        if c.colateral_sup <= aj.max_colateral and c.cobertura >= aj.min_cobertura and not c.toca_excepcion
    ]  # fmt: skip
    if not seguras:
        res.motivo = (
            "ninguna combinación cubre el ataque sin tocar tráfico legítimo"
            if expresables
            else "el WAF de destino no puede expresar las condiciones que distinguen el ataque"
        )
        if medidas["pct_cliente_mayor"] >= 90:
            res.motivo += "; como casi todo viene de un solo cliente, encaja mejor un límite de peticiones por IP"
        return res
    # a igual cobertura, la que menos toca el histórico y más condiciones lleva
    mejor = max(
        sorted(seguras, key=lambda c: str(c.condiciones)),  # desempate estable
        key=lambda c: (round(c.cobertura, 1), -c.colateral_sup, len(c.condiciones)),
    )
    res.decision, res.regla = CON_REGLA, Regla.de(mejor.condiciones)
    res.cobertura, res.casan = mejor.cobertura, mejor.casan
    res.colateral, res.colateral_sup = mejor.colateral, mejor.colateral_sup
    return res
