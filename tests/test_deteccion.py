"""Puntos 11 a 13 y 15: acción del WAF, 5xx, actores conocidos, volumen y contexto de la alerta."""

from __future__ import annotations

from typing import Any

import numpy as np

from centinela import motor
from centinela.modelo import ConstructorVentana, Normalizador, Regla
from centinela.motor import Ajustes, analiza, volumen
from centinela.redes import enmascara, red_de
from centinela.simulador import ATAQUES, RUTAS, SENSIBLES, ventana


def construye(eventos: list[dict[str, Any]], **k: Any) -> ConstructorVentana:
    c = ConstructorVentana(Normalizador([*RUTAS, *SENSIBLES], ["MiTienda/"]), **k)
    for e in eventos:
        c.agrega(e)
    return c


def ev(**mas: Any) -> dict[str, Any]:
    return {"metodo": "GET", "ruta": "/x", "estado": 200, "asn": 64500, "ua": "Java/17", **mas}


# --- 11: lo que el WAF ya ha parado -----------------------------------------------


def test_lo_bloqueado_o_desafiado_no_es_error_ni_trafico_a_cubrir() -> None:
    bloqueos = ("block", "BLOCK", "managed_challenge", "managedChallenge", "challenge", "CAPTCHA", "deny", "drop")
    c = construye([ev(estado=403, accion_waf=a) for a in bloqueos])
    t = c.trafico()
    assert t.total == 0 and c.mitigadas == len(bloqueos) and c.validos == len(bloqueos)
    pasan = ("allow", "log", "count", "skip", "challengeSolved", "", None)
    c = construye([ev(estado=403, accion_waf=a) for a in pasan])
    assert c.trafico().total == len(pasan) and not c.mitigadas and c.trafico().e4xx.sum() == len(pasan)


def test_un_ataque_que_el_waf_ya_bloquea_no_genera_alerta(base: Any) -> None:
    evs = ventana("escaner", 40)
    parado = [{**e, "accion_waf": "block"} if e["hostil"] else e for e in evs]
    opciones: dict[str, Any] = {"sensibles": SENSIBLES}
    assert analiza(construye(evs).trafico(), base, **opciones).decision == motor.CON_REGLA
    assert analiza(construye(parado).trafico(), base, **opciones).decision == motor.SIN_ALERTA


def test_los_5xx_se_cuentan_aparte() -> None:
    c = construye([ev(estado=503)] * 3 + [ev(estado=404)] * 2 + [ev()] * 5)
    assert c.e5xx == 3 and c.trafico().e4xx.sum() == 2


def test_la_senal_de_origen_no_cuenta_como_hostil(base: Any) -> None:
    evs = ventana("tranquila", 5) + [ev(ruta="/api/buscar", estado=503, ja4="", ua="Go-http-client/1.1")] * 3_000
    res = analiza(construye(evs).trafico(), base, sensibles=SENSIBLES)
    assert res.decision in (motor.SIN_HOSTILIDAD, motor.SIN_ALERTA)
    assert res.medidas["pct_5xx"] > 50


def test_rutas_sin_barra_y_con_dominio() -> None:
    c = construye([ev(ruta="api/x?q=1"), ev(ruta="https://www.example.com:443/api/y?z=2")])
    assert [f[11] for f in c.filas] == ["/api/x", "/api/y"]


def test_dice_que_campos_faltan() -> None:
    c = construye([{"metodo": "GET", "ruta": "/x", "estado": 200}, {"metodo": "GET", "estado": 200}])
    assert c.ausentes["asn"] == 2 and c.ausentes["ruta"] == 1 and c.ausentes["metodo"] == 0


# --- 12: actores conocidos --------------------------------------------------------


def test_un_actor_conocido_no_dispara_y_no_se_le_toca(base: Any) -> None:
    evs = ventana("escaner", 40)
    atacante = next(e for e in evs if e["hostil"])
    actor = {"asn": atacante["asn"], "ua": "", "nota": "DAST contratado"}
    c = construye(evs, actores=[actor])
    assert c.conocidos == {0: sum(e["asn"] == atacante["asn"] for e in evs)}
    res = analiza(c.trafico(), base, sensibles=SENSIBLES)
    assert res.decision != motor.CON_REGLA


def test_actor_por_asn_y_navegador_exige_las_dos_cosas() -> None:
    actor = {"asn": 64500, "ua": "java/", "nota": "socio"}
    c = construye([ev(), ev(asn=64501), ev(ua="curl/8")], actores=[actor])
    assert c.conocidos == {0: 1} and c.trafico().conocido.tolist() == [1, 0, 0]


def test_el_contexto_marca_redes_conocidas_y_enmascara_rutas() -> None:
    assert red_de(15169)[1] and "Google" in red_de(15169)[0]
    assert red_de(16509)[0] and not red_de(16509)[1]
    assert red_de(64500) == ("", False)
    assert enmascara("/reset/9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c") == "/reset/…"
    assert enmascara("/u/ana@example.com/x") == "/u/…/x"
    assert enmascara("/producto/123") == "/producto/123"
    assert "\n" not in enmascara("/a\nb") and len(enmascara("/a" * 200)) <= 128


# --- 13: volumen ------------------------------------------------------------------


def test_el_volumen_salta_solo_si_multiplica_y_no_se_habia_visto() -> None:
    aj = Ajustes()
    normal = [1_000 + 10 * i for i in range(40)]
    assert volumen(6_000, normal, aj) == 5.0 or round(volumen(6_000, normal, aj) or 0) == 5
    assert volumen(2_000, normal, aj) is None  # no llega a multiplicar
    assert volumen(100, [5] * 40, aj) is None  # pocas peticiones en valor absoluto
    assert volumen(6_000, normal[:5], aj) is None  # sin base suficiente
    assert volumen(6_000, [*normal, *[7_000] * 10], aj) is None  # a esa hora ya se ha visto


def test_los_ataques_del_simulador_siguen_igual_sin_actores(base: Any) -> None:
    for nombre in ATAQUES:
        evs = ventana(nombre, 123)
        a = analiza(construye(evs).trafico(), base, sensibles=SENSIBLES)
        assert a.decision in (motor.CON_REGLA, motor.SIN_REGLA), nombre
        if a.regla:
            assert isinstance(a.regla, Regla)
    assert np is not None


def test_la_evaluacion_ampliada_publica_lo_que_sale() -> None:
    from centinela.evaluacion import AMPLIADOS, evalua_ampliada

    r = evalua_ampliada("cloudflare", 2, 123)
    assert set(r["escenarios"]) == set(AMPLIADOS) and len(AMPLIADOS) == 9
    for x in r["escenarios"].values():
        for modo in ("sin_actores", "con_actores"):
            assert sum(x[modo]["decisiones"].values()) == 2
    # el actor conocido quita la regla contra el socio; el volumen nunca pone ninguna
    assert r["escenarios"]["b2b_con_404"]["con_actores"]["reglas"] == {}
    assert r["escenarios"]["flood_navegadores"]["sin_actores"]["reglas"] == {}
