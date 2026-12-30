"""Detección, construcción de la regla, prueba contra el histórico y abstención.

Aquí no participa ningún LLM. Con los mismos datos, el resultado es siempre el mismo.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from centinela.modelo import CAMPOS, Regla, Trafico

SIN_ALERTA = "sin_alerta"
SIN_HOSTILIDAD = "cambio_sin_hostilidad"
SIN_REGLA = "alerta_sin_regla"
CON_REGLA = "alerta_con_regla"
BASE_INSUFICIENTE = "base_insuficiente"
ALERTA_VOLUMEN = "alerta_volumen"  # mucho más tráfico que de costumbre: nunca lleva regla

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
    min_dias_semana: int = 14  # días de histórico desde los que se compara también con el mismo día de la semana
    max_reglas: int = 3  # cuando una sola no cubre lo bastante
    factor_volumen: float = 3.0  # veces la mediana de la misma hora desde las que avisa el volumen
    min_exceso_volumen: int = 300  # y con al menos estas peticiones de más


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
    otras: list[Parcial] = field(default_factory=list)  # reglas que completan a la principal
    cobertura_conjunta: float = 0.0
    foco: Regla | None = None  # el grupo del que salen las señales, aunque no haya regla


@dataclass(frozen=True)
class Parcial:
    regla: Regla
    cobertura: float
    casan: int
    colateral: float
    colateral_sup: float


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


def _cuotas(t: Trafico, campo: str, pesos: np.ndarray | None = None) -> dict[str | int, float]:
    """Parte del tráfico que casa con cada valor utilizable en una regla."""
    total = int((t.n if pesos is None else pesos).sum())
    if not total:
        return {}
    reparto = t.reparto(campo, pesos)
    if campo == "ua":  # cada grupo lleva varios tokens y una regla mira uno solo
        tokens: dict[str, int] = {}
        for grupo, k in reparto.items():
            for tok in set(grupo.strip("|").split("|")):
                if tok:
                    tokens[tok] = tokens.get(tok, 0) + k
        return {v: k / total for v, k in tokens.items()}
    return {v: k / total for v, k in reparto.items() if v}


def saltos(vent: Trafico, base: Trafico, aj: Ajustes, campos: Iterable[str] = CAMPOS) -> list[Salto]:
    """Valores cuya cuota sube con claridad frente a la semana, a la misma hora del día y, si hay histórico
    para ello, al mismo día de la semana."""
    otras = [p for p in (base.n_hora, base.n_semana) if p is not None and int(p.sum()) >= 2_000]
    fuera = []
    for campo in campos:
        ahora_de = _cuotas(vent, campo)
        antes_de = [_cuotas(base, campo), *(_cuotas(base, campo, p) for p in otras)]
        for valor in sorted(ahora_de):
            ahora = ahora_de[valor]
            if ahora < aj.min_cuota:
                continue
            antes = max(d.get(valor, 0.0) for d in antes_de)
            efecto = h_cohen(ahora, antes)
            if efecto >= aj.min_efecto:
                fuera.append(Salto(campo, valor, antes, ahora, efecto))
    return sorted(fuera, key=lambda s: (-s.efecto, s.campo, str(s.valor)))


def exceso_total(vent: Trafico, base: Trafico, campos: Iterable[str] = CAMPOS) -> float:
    """Peticiones que sobran en la ventana frente a lo que tocaría por el histórico.

    Cada campo reparte la ventana en valores que no se solapan; en cada uno se suma lo que sobra por
    encima del ruido (dos veces la raíz de lo esperado) y vale el campo que más explica. Así, tres
    atacantes distintos suman los tres aunque ninguna regla los cubra a la vez.
    """
    nv, nb = vent.total, base.total
    mayor = 0.0
    for campo in campos:
        antes = base.reparto(campo)
        suma = 0.0
        for valor, k in vent.reparto(campo).items():
            esperado = antes.get(valor, 0) / nb * nv
            if k - esperado > 2 * math.sqrt(max(esperado, 1.0)):
                suma += k - esperado
        mayor = max(mayor, suma)
    return mayor


MIN_VENTANAS_VOLUMEN = 12  # ventanas de la misma hora sin las que no se opina del volumen


def volumen(ahora: int, anteriores: Sequence[int], aj: Ajustes) -> float | None:
    """Por cuánto se ha multiplicado el volumen, si es para avisar; si no, None.

    ``anteriores`` son las peticiones de las ventanas de la misma hora en días anteriores. Salta cuando
    se multiplica la mediana, sobran bastantes en valor absoluto y además se pasa de lo que ya se había
    visto a esa hora (percentil 95). No dice nada de quién lo hace: nunca da una regla.
    """
    if len(anteriores) < MIN_VENTANAS_VOLUMEN:
        return None
    mediana, alto = (float(x) for x in np.percentile(np.asarray(anteriores), (50, 95)))
    factor = ahora / max(mediana, 1.0)
    if factor < aj.factor_volumen or ahora - mediana < aj.min_exceso_volumen or ahora <= alto:
        return None
    return round(factor, 1)


def pico_de_volumen(
    ventana: Trafico,
    sensibles: Sequence[str],
    totales: Sequence[int],
    peticiones: Mapping[str, Sequence[int]],
    fallos: Mapping[str, Sequence[int]],
    aj: Ajustes,
) -> dict[str, Any] | None:
    """Lo primero que se sale de lo normal: las peticiones o los fallos de una ruta sensible, o el total.

    ``ventana`` llega sin lo conocido ni lo exceptuado. Las tres series son las de la misma hora de otros días.
    """
    series: list[tuple[str, str, int, Sequence[int]]] = []
    for ruta in sensibles:
        m = ventana.condicion("ruta", ruta)
        series.append((ruta, "peticiones", int(ventana.n[m].sum()), peticiones[ruta]))
        series.append((ruta, "errores", int(ventana.e4xx[m].sum()), fallos[ruta]))
    series.append(("", "peticiones", ventana.total, totales))
    for ruta, tipo, ahora, anteriores in series:
        if factor := volumen(ahora, anteriores, aj):
            mediana = int(np.median(np.asarray(anteriores)))
            return {"ruta": ruta, "tipo": tipo, "ahora": ahora, "mediana": mediana, "factor": factor}
    return None


def _une(t: Trafico, campo: str, valores: Iterable[str | int]) -> np.ndarray:
    m = np.zeros(len(t.n), dtype=bool)
    for v in valores:
        m |= t.condicion(campo, v)
    return m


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
            if ip:  # sin IP no se puede saber cuántos clientes hay
                por_ip[ip] = por_ip.get(ip, 0) + k
    if 2 * sum(por_ip.values()) < n:  # con menos de la mitad identificada, tampoco
        por_ip = {}
    clientes, mayor = len(por_ip), max(por_ip.values(), default=0)
    # la insistencia puede repartirse entre varias rutas sensibles: cuenta el conjunto
    sensibles = list(sensibles)
    en_puerta = _une(g, "ruta", sensibles)
    cuota = float(g.n[en_puerta].sum()) / n
    cuota_base = float(base.n[_une(base, "ruta", sensibles)].sum()) / nb
    puerta = max(sensibles, key=lambda r: int(g.n[g.condicion("ruta", r)].sum()), default="") if cuota else ""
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
        "puerta_sensible": bool(puerta and cuota > 0.8 and h_cohen(cuota, cuota_base) > 1.2),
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


def _origen(vent: Trafico) -> dict[str, Any]:
    """Respuestas 5xx de la ventana. Es un fallo de la web, no una señal de ataque: no cuenta para decidir."""
    if vent.estado is None or not vent.total:
        return {}
    return {"pct_5xx": round(100 * float(vent.n[vent.estado >= 500].sum()) / vent.total, 1)}


def _candidatas(
    vent: Trafico,
    base: Trafico,
    sal: list[Salto],
    protegido: list[Trafico],
    aj: Ajustes,
    campos: tuple[str, ...],
    total: float,
) -> list[_Candidata]:
    valores: dict[str, list[str | int]] = {c: [] for c in campos}
    for s in sal:
        if len(valores[s.campo]) < 4:
            valores[s.campo].append(s.valor)
    for campo in campos:  # el valor dominante permite afinar una regla aunque no haya saltado
        cuotas = _cuotas(vent, campo)
        if cuotas:
            top = max(sorted(cuotas), key=lambda v: cuotas[v])
            if top not in valores[campo]:
                valores[campo].append(top)
    saltan = {(s.campo, s.valor) for s in sal}
    nv, nb = vent.total, base.total
    fuera = []
    for tam in range(1, len(campos) + 1):
        for elegidos in itertools.combinations(campos, tam):
            for combo in itertools.product(*(valores[c] for c in elegidos)):
                cond = dict(zip(elegidos, combo, strict=True))
                if saltan.isdisjoint(cond.items()):
                    continue
                mv = vent.mascara(cond)
                k = int(vent.n[mv].sum())
                if k < aj.min_peticiones:
                    continue
                mb = base.mascara(cond)
                kb, sup = _colateral(base, mb, aj)
                toca = any(bool(t.mascara(cond).any()) for t in protegido)
                exceso = k - kb / nb * nv
                fuera.append(_Candidata(cond, k, exceso, kb / nb, sup, toca))
    total = total or max((c.exceso for c in fuera), default=0.0)
    for c in fuera:
        c.cobertura = min(1.0, c.exceso / total) if total > 0 else 0.0
    return fuera


def _colateral(base: Trafico, mascara: np.ndarray, aj: Ajustes) -> tuple[int, float]:
    """Peticiones del histórico que casan y límite superior de su proporción.

    Además del histórico entero se mira cada mitad por separado (días pares e impares) y se anuncia lo
    peor de las tres. Es una comprobación de que la regla aguanta en las dos mitades, no una validación
    independiente: ambas intervienen al elegirla. Una mitad que ni sin ningún acierto podría bajar del
    máximo no se usa: no diría nada.
    """
    kb, nb = int(base.n[mascara].sum()), base.total
    sup = wilson_sup(kb, nb)
    if base.n_par is not None:
        for pesos in (base.n_par, base.n - base.n_par):
            n = int(pesos.sum())
            if wilson_sup(0, n) <= aj.max_colateral:
                sup = max(sup, wilson_sup(int(pesos[mascara].sum()), n))
    return kb, sup


def _conjunto(
    vent: Trafico, base: Trafico, cand: list[_Candidata], aj: Ajustes, total: float
) -> tuple[list[_Candidata], float]:
    """Hasta ``max_reglas`` candidatas que, juntas, cubren lo que ninguna cubre sola."""
    parte = aj.min_cobertura / aj.max_reglas  # cada una tiene que aportar algo que merezca una regla
    elegidas: list[_Candidata] = []
    union_v = np.zeros(len(vent.n), dtype=bool)
    union_b = np.zeros(len(base.n), dtype=bool)
    cubierto = 0.0
    pendientes = [c for c in cand if c.cobertura >= parte]
    while pendientes and len(elegidas) < aj.max_reglas:
        mejor: tuple[tuple[float, float, int], _Candidata, float] | None = None
        for c in pendientes:
            mv, mb = union_v | vent.mascara(c.condiciones), union_b | base.mascara(c.condiciones)
            kb, sup = _colateral(base, mb, aj)
            juntas = (float(vent.n[mv].sum()) - kb / base.total * vent.total) / total
            if juntas - cubierto < parte or sup > aj.max_colateral:
                continue
            nota = (round(juntas, 1), -c.colateral_sup, len(c.condiciones))
            if mejor is None or nota > mejor[0]:
                mejor = (nota, c, juntas)
        if mejor is None:
            break
        _, c, cubierto = mejor
        elegidas.append(c)
        union_v |= vent.mascara(c.condiciones)
        union_b |= base.mascara(c.condiciones)
        pendientes.remove(c)
    return (elegidas, min(1.0, cubierto)) if cubierto >= aj.min_cobertura else ([], 0.0)


def analiza(
    ventana: Trafico,
    base: Trafico,
    *,
    admitidas: Iterable[str] = CAMPOS,
    sensibles: Iterable[str] = (),
    excepciones: Iterable[Regla] = (),
    ajustes: Ajustes | None = None,
    protegida: Trafico | None = None,
    ignorados: Iterable[str] = (),
) -> Resultado:
    """Decide sobre una ventana.

    ``admitidas`` son las condiciones que el WAF de destino expresa con exactitud. Las demás
    sirven para detectar, pero nunca entran en la regla: así no hay que recortarla después.
    ``protegida`` es la ventana sin filtrar, si ``ventana`` llega ya recortada: lo exceptuado que
    haya en ella no se puede tocar. ``ignorados`` son campos cuyo histórico no es comparable.
    """
    aj = ajustes or Ajustes()
    admite, exc = set(admitidas), list(excepciones)
    if base.total < aj.min_base:
        return Resultado(BASE_INSUFICIENTE, motivo=f"histórico de {base.total} peticiones, hacen falta {aj.min_base}")
    campos = tuple(c for c in CAMPOS if c not in set(ignorados))
    if "ruta" not in campos:
        sensibles = ()
    protegido: list[Trafico] = []
    sospechosa = ventana
    if exc:
        todo = ventana if protegida is None else protegida
        for tabla, destino in ((todo, "ventana"), (base, "base")):
            fuera = np.zeros(len(tabla.n), dtype=bool)
            for r in exc:
                fuera |= tabla.mascara(r)
            if fuera.any():
                # lo exceptuado no dispara alertas, pero sí cuenta para no tocarlo
                protegido.append(tabla.filtra(fuera))
            if destino == "ventana" and len(ventana.n):
                propias = np.zeros(len(ventana.n), dtype=bool)
                for r in exc:
                    propias |= ventana.mascara(r)
                sospechosa = ventana.filtra(~propias)
    if ventana.conocido is not None and ventana.conocido.any():
        # un actor conocido no dispara alertas y ninguna regla puede tocarlo, igual que una excepción
        todo = ventana if protegida is None else protegida
        if todo.conocido is not None:
            protegido.append(todo.filtra(todo.conocido == 1))
        if sospechosa.conocido is not None:
            sospechosa = sospechosa.filtra(sospechosa.conocido == 0)
    if sospechosa.total < aj.min_peticiones:
        return Resultado(SIN_ALERTA, motivo="tráfico insuficiente en la ventana", medidas=_origen(sospechosa))
    vent = sospechosa.agrega()
    sal = saltos(vent, base, aj, campos)
    total = exceso_total(vent, base, campos) if sal else 0.0
    cand = _candidatas(vent, base, sal, protegido, aj, campos, total) if sal else []
    cand = [c for c in cand if c.exceso > 0]
    if not cand:
        return Resultado(SIN_ALERTA, saltos=sal, medidas=_origen(sospechosa))
    total = total or max(c.exceso for c in cand)
    foco = max(cand, key=lambda c: (c.exceso / math.sqrt(c.casan), len(c.condiciones)))
    senales, medidas = _senales(sospechosa, base, foco.condiciones, sensibles)
    medidas |= _origen(sospechosa)
    res = Resultado(SIN_HOSTILIDAD, saltos=sal, senales=senales, medidas=medidas, foco=Regla.de(foco.condiciones))
    if sum(senales.values()) < aj.min_senales or not any(senales[k] for k in HOSTILES):
        res.motivo = "el tráfico ha cambiado, pero no se comporta como un ataque"
        return res
    res.decision = SIN_REGLA
    expresables = [c for c in cand if set(c.condiciones) <= admite]
    inocuas = sorted(
        (c for c in expresables if c.colateral_sup <= aj.max_colateral and not c.toca_excepcion),
        key=lambda c: str(c.condiciones),  # desempate estable
    )
    seguras = [c for c in inocuas if c.cobertura >= aj.min_cobertura]
    if seguras:
        # a igual cobertura, la que menos toca el histórico y más condiciones lleva
        elegidas = [max(seguras, key=lambda c: (round(c.cobertura, 1), -c.colateral_sup, len(c.condiciones)))]
        conjunta = elegidas[0].cobertura
    else:
        elegidas, conjunta = _conjunto(vent, base, inocuas, aj, total)
    if not elegidas:
        res.motivo = (
            "ninguna combinación cubre el ataque sin tocar tráfico legítimo"
            if expresables
            else "el WAF de destino no puede expresar las condiciones que distinguen el ataque"
        )
        if medidas["pct_cliente_mayor"] >= 90:
            res.motivo += "; como casi todo viene de un solo cliente, encaja mejor un límite de peticiones por IP"
        return res
    mejor, *resto = elegidas
    res.decision, res.regla = CON_REGLA, Regla.de(mejor.condiciones)
    res.cobertura, res.casan, res.cobertura_conjunta = mejor.cobertura, mejor.casan, conjunta
    res.colateral, res.colateral_sup = mejor.colateral, mejor.colateral_sup
    res.otras = [Parcial(Regla.de(c.condiciones), c.cobertura, c.casan, c.colateral, c.colateral_sup) for c in resto]
    return res
