from __future__ import annotations

import numpy as np
import pytest

from centinela import motor
from centinela.compiladores import CONDICIONES
from centinela.evaluacion import evalua, tabla
from centinela.modelo import CAMPOS, ConstructorVentana, Normalizador, Regla, Trafico
from centinela.motor import Ajustes, analiza, h_cohen, wilson_sup
from centinela.simulador import APP_NUEVA, ATAQUES, GO, SENSIBLES, ventana


def test_wilson_y_cohen() -> None:
    assert wilson_sup(0, 0) == 1.0
    assert wilson_sup(0, 3_000) > 0.001 > wilson_sup(0, 4_000)
    assert wilson_sup(10, 100) == pytest.approx(0.1744, abs=1e-3)
    assert h_cohen(0.5, 0.5) == 0
    assert h_cohen(0.28, 0.001) > h_cohen(0.68, 0.40)


@pytest.mark.parametrize("escenario", [a for a in ATAQUES if a != "mimetico"])
@pytest.mark.parametrize("waf", CONDICIONES)
def test_ataques_con_regla(base: Trafico, escenario: str, waf: str) -> None:
    evs = ventana(escenario, 5)
    r = analiza(tabla(evs), base, admitidas=CONDICIONES[waf], sensibles=SENSIBLES)
    assert r.decision == motor.CON_REGLA and r.regla
    assert set(r.regla.dic()) <= set(CONDICIONES[waf])
    m, h = tabla(evs).mascara(r.regla), np.array([e["hostil"] for e in evs])
    assert m[h].mean() > 0.9 and m[~h].mean() < 0.005
    assert r.colateral_sup <= 0.001


def test_mimetico_avisa_sin_regla(base: Trafico) -> None:
    r = analiza(tabla(ventana("mimetico", 5)), base, sensibles=SENSIBLES)
    assert r.decision == motor.SIN_REGLA and r.regla is None and r.motivo


@pytest.mark.parametrize("escenario", ["tranquila", "campana", "version_app"])
@pytest.mark.parametrize("semilla", range(5))
def test_trafico_inocente_sin_alerta(base: Trafico, escenario: str, semilla: int) -> None:
    r = analiza(tabla(ventana(escenario, 100 + semilla)), base, sensibles=SENSIBLES)
    assert r.decision in (motor.SIN_ALERTA, motor.SIN_HOSTILIDAD)


def test_version_nueva_salta_pero_no_es_hostil(base: Trafico) -> None:
    r = analiza(tabla(ventana("version_app", 3)), base, sensibles=SENSIBLES)
    assert APP_NUEVA in [s.valor for s in r.saltos]
    assert r.decision == motor.SIN_HOSTILIDAD


def test_excepcion_no_alerta_ni_se_toca(base: Trafico) -> None:
    v = tabla(ventana("escaner", 5))
    r = analiza(v, base, sensibles=SENSIBLES, excepciones=[Regla.de({"ja4": GO})])
    assert r.decision == motor.SIN_ALERTA


def test_condicion_no_expresable_da_alerta_sin_regla(base: Trafico) -> None:
    r = analiza(tabla(ventana("escaner", 5)), base, admitidas=["metodo"], sensibles=SENSIBLES)
    assert r.decision == motor.SIN_REGLA


def test_historico_corto_no_opina(base: Trafico) -> None:
    r = analiza(tabla(ventana("escaner", 5)), base.filtra(np.arange(len(base.n)) < 1), ajustes=Ajustes(min_base=10**9))
    assert r.decision == motor.BASE_INSUFICIENTE


def test_determinista_y_sin_depender_del_orden(base: Trafico) -> None:
    evs = ventana("escaner", 5)
    a = analiza(tabla(evs), base, sensibles=SENSIBLES)
    b = analiza(tabla(evs[::-1]), base, sensibles=SENSIBLES)
    assert a.regla == b.regla and a.decision == b.decision


def test_ventana_vacia(base: Trafico) -> None:
    assert analiza(tabla([]), base).decision == motor.SIN_ALERTA


def test_agregar_no_cambia_las_cuentas() -> None:
    t = tabla(ventana("escaner", 9))
    a = t.agrega()
    assert len(a.n) < len(t.n)
    for r in ({"ja4": GO}, {"ua": "Chrome/"}, {"ruta": "/api/", "metodo": "GET"}):
        assert t.n[t.mascara(r)].sum() == a.n[a.mascara(r)].sum()


def test_prefijos_anidados_y_tokens() -> None:
    norm = Normalizador(["/api", "/api/pago"])
    assert norm.grupo_ruta("/api/pago/1") == "/api/pago" and norm.grupo_ruta("/otra") == ""
    c = ConstructorVentana(norm)
    comun = {"metodo": "GET", "estado": 200, "ua": "x HeadlessChrome/1"}
    c.agrega({**comun, "ruta": "/api/pago?x=/login"})
    c.agrega({**comun, "ruta": "/api/ver"})
    t = c.trafico()
    assert t.mascara({"ruta": "/api"}).tolist() == [True, True]
    assert t.mascara({"ruta": "/api/pago"}).tolist() == [True, False]
    assert t.mascara({"ua": "Chrome/"}).all()  # igual que haría «contiene» en el WAF


def test_registros_ilegibles_y_hostiles() -> None:
    c = ConstructorVentana(Normalizador([]))
    for malo in ({}, {"metodo": "GET", "ruta": "/", "estado": "x"}, {"metodo": "GET", "ruta": "/", "estado": 99}):
        c.agrega(malo)
    assert c.invalidos == 3 and not c.filas
    c.agrega(
        {"metodo": 'GET" or 1', "ruta": "/", "estado": 200, "ja4": '" or true', "asn": "AS64505", "ua": '"', "n": 3}
    )
    t = c.trafico()
    assert (t.ja4[0], t.asn[0], t.metodo[0], t.ua[0], t.n[0]) == ("", 64505, "", "", 3)


@pytest.mark.parametrize(
    "mala",
    [
        {},
        {"ip": "1.1.1.1"},
        {"ja4": 'x" or 1'},
        {"asn": "64505"},
        {"asn": True},
        {"metodo": "get"},
        {"ruta": '/"'},
        {"ua": "a b c"},
    ],
)
def test_regla_rechaza_valores_no_validos(mala: dict) -> None:
    with pytest.raises(ValueError):
        Regla.de(mala)


def test_evaluacion_pequena() -> None:
    r = evalua("cloudflare", repeticiones=2, semilla=123)
    assert set(r["decisiones"]) == {*ATAQUES, "tranquila", "campana", "version_app"}
    assert max(r["dano_maximo"].values()) < 0.005
    assert set(CAMPOS) == set(CONDICIONES["cloudflare"])


def test_un_rastreador_frenado_con_429_no_es_un_ataque(base: Trafico) -> None:
    """Visto en tráfico real: lee artículos deprisa y el WAF ya le responde 429."""
    evs = ventana("tranquila", 5) + [
        {"ip": "a", "asn": 64511, "ja4": "", "ua": "Firefox/78.0", "metodo": "GET", "ruta": f"/articulo-{i}/",
         "estado": 429 if i % 4 else 200, "hostil": False}
        for i in range(900)
    ]  # fmt: skip
    assert analiza(tabla(evs), base, sensibles=SENSIBLES).decision == motor.SIN_HOSTILIDAD


def test_un_solo_cliente_sugiere_limite_por_ip(base: Trafico) -> None:
    evs = [{**e, "ip": "a"} if e["hostil"] else e for e in ventana("escaner", 5)]
    r = analiza(tabla(evs), base, admitidas=["metodo"], sensibles=SENSIBLES)
    assert r.decision == motor.SIN_REGLA and "por IP" in r.motivo and r.medidas["pct_cliente_mayor"] >= 90
