"""Hallazgos de la revisión de la 0.3.0 en la normalización y el motor."""

from __future__ import annotations

import tracemalloc
from typing import Any

import numpy as np
import pytest

from centinela import motor
from centinela.evaluacion import tabla
from centinela.fuentes import PLANTILLAS, renombra
from centinela.modelo import ConstructorVentana, Normalizador, Regla, Trafico
from centinela.motor import Ajustes, analiza
from centinela.simulador import GO, SENSIBLES, UA_CHROME, ventana

SOCIO = "t13d1111h2_abcdefabcdef_abcdefabcdef"


def _peticion(ip: str, asn: int, ja4: str, ua: str, ruta: str, estado: int, hostil: bool = True) -> dict[str, Any]:
    return {"ip": ip, "asn": asn, "ja4": ja4, "ua": ua, "metodo": "GET", "ruta": ruta, "estado": estado,
            "hostil": hostil}  # fmt: skip


def _tres_identidades(por_cada: int = 400) -> list[dict[str, Any]]:
    r = np.random.default_rng(1)
    uas = ("curl/8.5", "python-requests/2.31", "Go-http-client/2.0")
    return [
        _peticion(f"a{i}_{k % 50}", 64601 + i, f"t13d190900_222222222222_eeeeeeeeeee{i}", uas[i],
                  f"/s{r.integers(10**6)}", 404)
        for i in range(3) for k in range(por_cada)
    ]  # fmt: skip


def test_c3_la_cobertura_es_sobre_todo_el_exceso(base: Trafico) -> None:
    ataque = _tres_identidades()
    evs = ventana("tranquila", 5) + ataque
    res = analiza(tabla(evs), base, sensibles=SENSIBLES)
    assert res.decision == motor.CON_REGLA and res.regla
    reales = tabla(ataque)
    for regla, cobertura in [(res.regla, res.cobertura), *((o.regla, o.cobertura) for o in res.otras)]:
        cubierta = reales.n[reales.mascara(regla)].sum() / reales.total
        assert cobertura == pytest.approx(cubierta, abs=0.08), regla
    # hacen falta las tres reglas, y juntas sí cubren
    assert len(res.otras) == 2 and res.cobertura_conjunta > 0.85
    m = reales.mascara(res.regla)
    for o in res.otras:
        m |= reales.mascara(o.regla)
    assert reales.n[m].sum() / reales.total > 0.95


def test_c3_si_ni_tres_reglas_llegan_no_propone(base: Trafico) -> None:
    r = np.random.default_rng(1)
    ataque = [
        _peticion(f"a{i}_{k}", 64601 + i, f"t13d190900_222222222222_{i:012d}", f"curl/{i}", f"/s{r.integers(10**6)}",
                  404)
        for i in range(12) for k in range(100)
    ]  # fmt: skip
    res = analiza(tabla(ventana("tranquila", 5) + ataque), base, sensibles=SENSIBLES)
    assert res.decision == motor.SIN_REGLA and res.regla is None and not res.otras


def test_c4_lo_exceptuado_de_la_ventana_cuenta_para_no_tocarlo(base: Trafico) -> None:
    r = np.random.default_rng(1)
    socio = [_peticion(f"s{k % 5}", 64700, SOCIO, "okhttp/4", "/api/buscar", 200, False) for k in range(300)]
    ataque = [_peticion(f"a{k % 2}", 64700, GO, UA_CHROME, f"/s{r.integers(10**6)}", 404) for k in range(900)]
    ventana_ = tabla(ventana("tranquila", 5) + socio + ataque)
    excepcion = Regla.de({"ja4": SOCIO})
    res = analiza(ventana_, base, admitidas=["asn"], sensibles=SENSIBLES, excepciones=[excepcion])
    assert res.decision == motor.SIN_REGLA and res.regla is None
    # si la ventana llega ya filtrada por otro motivo, la protegida se pasa aparte
    sin_socio = ventana_.filtra(~ventana_.mascara(excepcion))
    res = analiza(sin_socio, base, admitidas=["asn"], excepciones=[excepcion], protegida=ventana_)
    assert res.regla is None


def test_c6_sin_ruta_o_sin_metodo_no_valen() -> None:
    c = ConstructorVentana(Normalizador(["/api/"]))
    for registro in ({"estado": 404}, {"estado": 404, "metodo": "GET"}, {"estado": 404, "ruta": "/x"},
                     {"estado": 404, "metodo": "GET", "ruta": ""}, {"estado": 404, "metodo": "", "ruta": "/x"}):  # fmt: skip
        c.agrega(renombra(registro, PLANTILLAS["normalizado"]))
    assert (c.validos, c.invalidos) == (0, 5)


def test_c8_sin_ip_no_se_inventa_un_solo_cliente(base: Trafico) -> None:
    evs = [{k: v for k, v in e.items() if k != "ip"} for e in ventana("escaner", 5)]
    res = analiza(tabla(evs), base, admitidas=["metodo"], sensibles=SENSIBLES)
    assert res.decision == motor.SIN_REGLA and "un solo cliente" not in res.motivo
    assert res.medidas["clientes"] == 0 and res.medidas["pct_cliente_mayor"] == 0


def test_c9_cardinalidad_alta_sin_memoria_cuadratica(base: Trafico) -> None:
    filas = tabla(ventana("tranquila", 5)).filas()
    filas += [(f"t13d1909{i % 256:02x}_{i:012x}_{i:012x}", 64505, "", "GET", "", 1, 1, 1, 0) for i in range(200_000)]
    v = Trafico.de_filas([(*f, 0, "ip", "/x") for f in filas])
    tracemalloc.start()
    try:
        res = analiza(v, base, sensibles=SENSIBLES)
        pico = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert res.decision in (motor.SIN_REGLA, motor.CON_REGLA)
    assert pico < 500 * 2**20, f"{pico / 2**20:.0f} MB"


def test_c20_insistencia_repartida_entre_rutas_sensibles(base: Trafico) -> None:
    ataque = [
        _peticion(f"a{k}", 64505 + k % 2, "t13d1812h1_333333333333_ffffffffffff", UA_CHROME, SENSIBLES[k % 3], 401)
        for k in range(900)
    ]
    res = analiza(tabla(ventana("tranquila", 5) + ataque), base, sensibles=SENSIBLES)
    assert res.senales["puerta_sensible"] and res.medidas["puerta"] in SENSIBLES


def test_c2_un_campo_ignorado_no_entra_en_nada(base: Trafico) -> None:
    res = analiza(tabla(ventana("escaner", 40)), base, sensibles=SENSIBLES, ignorados=["ruta"])
    assert all(s.campo != "ruta" for s in res.saltos) and not res.senales["puerta_sensible"]
    assert res.regla is None or "ruta" not in res.regla.dic()


def test_c21_el_colateral_se_comprueba_en_la_otra_mitad(base: Trafico) -> None:
    ventana_ = tabla(ventana("escaner", 40))
    sin = analiza(ventana_, base, sensibles=SENSIBLES)
    assert sin.regla
    # el mismo tráfico que casa con la regla, concentrado en los días impares del histórico
    ataque = tabla([e for e in ventana("escaner", 41) if e["hostil"]]).agrega()
    mezcla = Trafico.de_filas(base.filas() + ataque.filas()[:1])
    mezcla.n[-1] = max(1, int(base.total * 0.0007))
    mezcla.n_par = np.zeros(len(mezcla.n), dtype=np.int64)
    mezcla.n_par[:-1] = mezcla.n[:-1] // 2
    k = int(mezcla.n[-1])
    res = analiza(ventana_, mezcla, sensibles=SENSIBLES)
    if res.regla and mezcla.mascara(res.regla)[-1]:
        assert res.colateral_sup >= motor.wilson_sup(k, int((mezcla.n - mezcla.n_par).sum())) - 1e-9


def test_c22_mismo_dia_de_la_semana(base: Trafico) -> None:
    ventana_ = tabla(ventana("campana", 3))
    normal = motor.saltos(ventana_, base, Ajustes())
    assert any(s.campo == "ruta" and s.valor == "/producto/" for s in normal)
    # si este día de la semana siempre es así, no es un salto
    con = base.filtra(np.ones(len(base.n), dtype=bool))
    con.n_semana = np.where(con.condicion("ruta", "/producto/"), con.n, con.n // 20)
    assert not any(s.campo == "ruta" and s.valor == "/producto/" for s in motor.saltos(ventana_, con, Ajustes()))
