"""Prototipo: propone reglas de WAF a partir de logs normalizados. Sin dependencias fuera de numpy/pandas.
El LLM no participa en nada de este fichero: aquí se detecta, se construye la regla, se prueba y se decide abstenerse."""
import itertools, json, math
import numpy as np, pandas as pd

CAMPOS = ["ja4", "asn", "ua", "metodo", "plantilla"]      # la IP no está a propósito
MAX_COLATERAL = 0.001      # 0,1 % del tráfico de los 7 días, medido con el límite superior de Wilson
MIN_COBERTURA = 0.50       # la regla debe explicar al menos la mitad del exceso
MIN_H = 0.35               # tamaño del efecto (h de Cohen) para considerar algo un salto
MIN_HOSTIL = 2             # señales de comportamiento hostil necesarias

def wilson_sup(k, n, z=1.96):
    if n == 0: return 1.0
    p = k / n
    return (p + z*z/(2*n) + z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / (1 + z*z/n)

def h_cohen(p1, p0):
    return 2*math.asin(math.sqrt(p1)) - 2*math.asin(math.sqrt(p0))

def saltos(vent, base):
    """Valores cuya cuota de tráfico ha subido de forma clara frente a los 7 días previos."""
    out = []
    for c in CAMPOS:
        a, b = vent[c].value_counts(normalize=True), base[c].value_counts(normalize=True)
        for v, p in a.items():
            h = h_cohen(p, b.get(v, 0.0))
            if h >= MIN_H and p >= 0.03:
                out.append(dict(campo=c, valor=v, antes=float(b.get(v, 0.0)), ahora=float(p), h=round(h, 2)))
    return sorted(out, key=lambda s: -s["h"])

_cache = {}
def aplica(df, regla):
    m = np.ones(len(df), bool)
    for c, v in regla.items():
        if len(df) > 100000:                      # la línea base se reutiliza: se guardan sus máscaras
            k = (id(df), c, v)
            if k not in _cache: _cache[k] = (df, df[c].values == v)
            m &= _cache[k][1]
        else: m &= (df[c].values == v)
    return m

def senales(g, base):
    """Comportamiento del grupo que casa con la regla. Nada de esto depende de textos que controle el atacante."""
    n = len(g); e4 = g.estado.between(400, 499).mean(); div = g.ruta.nunique() / n
    b4 = base.estado.between(400, 499).mean(); top = g.plantilla.value_counts(normalize=True)
    ptop = base.plantilla.eq(top.index[0]).mean()
    return dict(
        errores=bool(e4 > max(0.25, 4*b4)),
        muchas_rutas=bool(div > 0.5 and n >= 100),
        control_404=bool((g.plantilla.eq("/{inexistente}") & g.estado.eq(404)).mean() > 0.05),
        una_sola_puerta=bool(top.iloc[0] > 0.8 and h_cohen(top.iloc[0], ptop) > 1.2),
        sin_estaticos=bool(g.plantilla.eq("/static/{f}").mean() < 0.02 and n >= 100),
    ), dict(n=n, pct_4xx=round(float(e4), 3), rutas_distintas=int(g.ruta.nunique()), clientes=int(g.ip.nunique()))

def propone(vent, base, hostilidad=True, abstencion=True):
    s = saltos(vent, base)
    if not s: return dict(decision="sin_alerta")
    exceso_total = 0; cand = []
    vals = {}
    for x in s: vals.setdefault(x["campo"], []).append(x["valor"])
    # se añaden los valores dominantes de cada campo para poder afinar (p. ej. método GET)
    for c in CAMPOS:
        vals.setdefault(c, []); d = vent[c].value_counts().index[0]
        if d not in vals[c]: vals[c].append(d)
    nb, nv = len(base), len(vent)
    vistos = set()
    for r in range(1, 5):
        for campos in itertools.combinations(CAMPOS, r):
            for combo in itertools.product(*(vals[c][:4] for c in campos)):
                regla = dict(zip(campos, combo))
                if not any(x["campo"] in regla and regla[x["campo"]] == x["valor"] for x in s): continue
                mv = aplica(vent, regla); k = int(mv.sum())
                if k < 50: continue
                kb = int(aplica(base, regla).sum())
                exc = k - kb/nb*nv
                cand.append(dict(regla=regla, casan=k, exceso=exc, colateral=kb/nb, colateral_sup=wilson_sup(kb, nb), m=mv))
    if not cand: return dict(decision="sin_alerta", saltos=s)
    exceso_total = max(c["exceso"] for c in cand)
    for c in cand: c["cobertura"] = c["exceso"]/exceso_total if exceso_total > 0 else 0
    # evidencias medidas sobre el grupo que más exceso acumula con menos ruido
    foco = max(cand, key=lambda c: c["exceso"]/ (c["casan"]**0.5))
    sen, med = senales(vent[foco["m"]], base)
    if hostilidad and sum(sen.values()) < MIN_HOSTIL:
        return dict(decision="cambio_sin_hostilidad", saltos=s, senales=sen, medidas=med)
    seguras = [c for c in cand if c["colateral_sup"] <= MAX_COLATERAL and c["cobertura"] >= MIN_COBERTURA]
    if not seguras:
        if abstencion: return dict(decision="alerta_sin_regla", saltos=s, senales=sen, medidas=med)
        seguras = [max(cand, key=lambda c: c["cobertura"])]
    # a igual cobertura (redondeada), la que toca menos tráfico histórico y tiene más condiciones
    m = max(seguras, key=lambda c: (round(c["cobertura"], 1), -c["colateral_sup"], len(c["regla"])))
    return dict(decision="alerta_con_regla", regla=m["regla"], cobertura=round(m["cobertura"], 3), casan=m["casan"],
                colateral=m["colateral"], colateral_sup=m["colateral_sup"], saltos=s, senales=sen, medidas=med)
