from __future__ import annotations

import http.client
import json
import threading
import time
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from centinela import montaje, motor
from centinela.cloudflare import Analiticas, Cloudflare
from centinela.config import carga, interpreta, lee_secretos
from centinela.cuenta_demo import DOMINIOS, CuentaDemo
from centinela.errores import ConfigError, FuenteError, ServicioExternoError
from centinela.llm import LLM
from centinela.motor import Resultado
from centinela.panel import Panel, crea_servidor
from centinela.servicio import Centinela
from centinela.simulador import RUTAS, SENSIBLES

TIENDA, BLOG = "a" * 32, "b" * 32
AHORA = 1_800_000_000 // 600 * 600 + 300


@pytest.fixture(scope="module")
def cuenta() -> Iterator[CuentaDemo]:
    c = CuentaDemo(AHORA, por_ventana=60)
    yield c
    c.cierra()


def api(c: CuentaDemo, token: str = "demo") -> Cloudflare:
    return Cloudflare(token, c.url, pausa=0)


def eleccion(c: CuentaDemo, *zonas: str, **mas: Any) -> dict[str, Any]:
    return {
        "waf": "cloudflare", "siem": {"tipo": "cloudflare", "url": c.url, "pausa": 0}, "url_cloudflare": c.url,
        "dominios": [{"id": z, "nombre": DOMINIOS[z][0], "plan": DOMINIOS[z][1]} for z in zonas],
        "rutas": RUTAS, "sensibles": SENSIBLES, "aplicar": True, "secretos": {"CLOUDFLARE_TOKEN": "demo"}, **mas,
    }  # fmt: skip


def test_zonas_y_token(cuenta: CuentaDemo) -> None:
    assert [z.nombre for z in api(cuenta).zonas()] == ["blog.example", "clientes.example", "tienda.example"]
    with pytest.raises(ServicioExternoError) as e:
        api(cuenta, "otro").zonas()
    assert e.value.codigo == 403


def test_analiticas_parten_paginas_llenas(cuenta: CuentaDemo) -> None:
    f = cuenta.ataque
    entero = list(Analiticas(api(cuenta), TIENDA, True).lee(f, f + 600))
    cuenta.pagina = 300
    try:
        partido = list(Analiticas(api(cuenta), TIENDA, True).lee(f, f + 600))
        cuenta.pagina = 5
        with pytest.raises(FuenteError, match="por minuto"):
            list(Analiticas(api(cuenta), TIENDA, True).lee(f, f + 600))
    finally:
        cuenta.pagina = 10_000
    total = len(cuenta.eventos(TIENDA, f))
    assert sum(x["n"] for x in entero) == sum(x["n"] for x in partido) == total


def test_ja4_solo_si_el_plan_lo_da(cuenta: CuentaDemo) -> None:
    with pytest.raises(FuenteError, match="ja4"):
        list(Analiticas(api(cuenta), BLOG, True).lee(cuenta.ataque, cuenta.ataque + 600))
    cfg, _ = montaje.construye(eleccion(cuenta, TIENDA, BLOG), "x.db")
    tienda, blog = cfg["servicios"]["tienda-example"], cfg["servicios"]["blog-example"]
    assert "ja4" in tienda["condiciones"] and tienda["opciones_waf"] == {"accion": "log"}
    assert "ja4" not in blog["condiciones"] and blog["opciones_waf"] == {"accion": "managed_challenge"}


def test_de_la_eleccion_a_la_regla_en_cloudflare(cuenta: CuentaDemo, tmp_path: Path) -> None:
    ruta = tmp_path / "centinela.toml"
    cfg, sec = montaje.construye(eleccion(cuenta, TIENDA, BLOG), str(tmp_path / "c.db"))
    montaje.guarda(ruta, cfg, sec)
    assert ruta.stat().st_mode & 0o077 == 0 and "demo" not in ruta.read_text().split("[servicios")[0]
    entorno = lee_secretos(ruta)
    assert entorno["CLOUDFLARE_TOKEN"] == "demo"
    c = Centinela(carga(ruta, entorno), entorno)
    pids = {}
    for s in c.cfg.servicios.values():
        assert c.carga_historico(s, 7, AHORA - 600) == 1008
        decision, pids[s.nombre] = c.procesa(s, cuenta.ataque)
        assert decision == motor.CON_REGLA
    pid = pids["tienda-example"]
    c.aprueba(pid, "ana", "claro", aplicar=True)
    assert [r["ref"] for r in cuenta.reglas[TIENDA]] == [f"centinela_{pid}"]
    assert cuenta.reglas[TIENDA][0]["action"] == "log" and c.bd.propuesta(pid)["aplicada"]["zona"] == TIENDA
    # repetir no duplica, y al caducar se retira sola
    api(cuenta).aplica(TIENDA, f"centinela_{pid}", "x", "log", "x")
    assert len(cuenta.reglas[TIENDA]) == 1
    c.bd.caduca_aprobadas(int(time.time()) + 25 * 3600)
    assert c.retira_vencidas() == 0 and cuenta.reglas[TIENDA] == [] and c.bd.por_retirar() == []
    assert [x["accion"] for x in c.bd.auditoria(pid)] == ["aprobada", "aplicando", "aplicada", "caducada", "retirada"]


def test_si_cloudflare_falla_se_puede_reintentar(cuenta: CuentaDemo, tmp_path: Path) -> None:
    cfg, sec = montaje.construye(eleccion(cuenta, BLOG), str(tmp_path / "c.db"))
    c = Centinela(interpreta(cfg), sec)
    s = c.cfg.servicios["blog-example"]
    c.carga_historico(s, 7, AHORA - 600)
    _, pid = c.procesa(s, cuenta.ataque)
    assert pid
    c._aplicadores[("cloudflare", "")] = api(cuenta, "caducado")
    with pytest.raises(ServicioExternoError):
        c.aprueba(pid, "ana", "", aplicar=True)
    assert c.bd.propuesta(pid)["estado"] == "aprobada" and not c.bd.propuesta(pid)["aplicada"]
    c._aplicadores.clear()
    c.aprueba(pid, "ana", "", aplicar=True)
    c.bd.revisa(pid, "rechazada", "ana", "era un cliente")
    c._aplicadores[("cloudflare", "")] = api(cuenta, "caducado")
    assert c.retira_vencidas() == 1 and len(cuenta.reglas[BLOG]) == 1  # no se da por retirada
    c._aplicadores.clear()
    assert c.retira_vencidas() == 0 and cuenta.reglas[BLOG] == []


def test_aplicar_hay_que_activarlo(cuenta: CuentaDemo, tmp_path: Path) -> None:
    cfg, sec = montaje.construye(eleccion(cuenta, TIENDA, aplicar=False), str(tmp_path / "c.db"))
    assert not Centinela(interpreta(cfg), sec).puede_aplicar("tienda-example")


@pytest.mark.parametrize(("waf", "tipo", "extra"), [
    ("aws", "splunk", {}), ("f5_xc", "opensearch", {"usuario": "u"}), ("akamai", "xsiam", {"clave_id": "3"}),
])  # fmt: skip
def test_otros_siem_y_waf(tmp_path: Path, waf: str, tipo: str, extra: dict[str, str]) -> None:
    e = {"waf": waf, "dominios": [{"nombre": "www.example.com"}], "secretos": {"SIEM_SECRETO": "s"},
         "siem": {"tipo": tipo, "url": "https://siem.example.com", "indice": "waf_logs", **extra},
         "modelo": {"modo": "mixto", "local": "qwen4"}}  # fmt: skip
    cfg, sec = montaje.construye(e, str(tmp_path / "c.db"))
    assert tomllib.loads(montaje.a_toml(cfg)) == cfg
    c = Centinela(interpreta(cfg), {**sec, "ANTHROPIC_API_KEY": "k"})
    assert c.fuente(c.cfg.servicios["www-example-com"])
    assert c.llm and c.llm.debate and c.llm.juez.tipo == "anthropic" and c.llm.analista.tipo == "ollama"
    for malo in ({"indice": 'waf" | delete'}, {"indice": ""}):
        with pytest.raises(ConfigError, match="índice"):
            montaje.construye({**e, "siem": {**e["siem"], **malo}}, "x")
    with pytest.raises(ConfigError, match="dominio"):
        montaje.construye({**e, "dominios": [{"nombre": 'x.com" OR 1'}]}, "x")


def test_debate_con_dos_modelos(servidor: Any) -> None:
    def r(p: dict[str, Any]) -> tuple[int, Any]:
        texto = json.dumps(
            {"veredicto": "duda", "explicacion": "habla " + ("Claude" if "messages" in p["ruta"] else "Qwen")}
        )
        if p["ruta"] == "/v1/messages":
            return 200, {"content": [{"type": "thinking", "thinking": "x"}, {"type": "text", "text": texto}]}
        return 200, {"message": {"content": texto}}

    servidor.responde = r
    juez = {"tipo": "anthropic", "modelo": "claude", "url": servidor.url, "secreto_env": "K", "esfuerzo": "high"}
    o = LLM({"tipo": "ollama", "modelo": "q", "url": servidor.url, "debate": True, "juez": juez}, {"K": "k"}).opina(
        Resultado("x")
    )
    assert o.explicacion == "habla Claude" and [x[1] for x in o.debate] == ["habla Qwen"] * 2
    ultima = servidor.peticiones[-1]["json"]
    assert ultima["output_config"]["effort"] == "high" and "analista_1" in ultima["messages"][0]["content"]


@pytest.fixture
def web(tmp_path: Path) -> Iterator[tuple[Panel, int]]:
    p = Panel(tmp_path / "centinela.toml", demo=True)
    s = crea_servidor(p, 0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield p, s.server_address[1]
    p._para.set()
    p._despierta.set()
    s.shutdown()
    s.server_close()
    if p._hilo:
        p._hilo.join(30)
    p.cuenta.cierra()


def pide(puerto: int, metodo: str, ruta: str, cuerpo: Any = None, **cab: str) -> tuple[int, dict[str, str], str]:
    c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=60)
    c.request(
        metodo,
        ruta,
        json.dumps(cuerpo) if cuerpo is not None else None,
        {k.replace("_", "-"): v for k, v in cab.items()},
    )
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()


def test_panel_cerrado_a_extranos(web: tuple[Panel, int]) -> None:
    p, puerto = web
    dentro = {"Cookie": f"centinela={p.clave}"}
    assert pide(puerto, "GET", "/")[0] == 403 and pide(puerto, "GET", "/?clave=mala")[0] == 403
    assert pide(puerto, "GET", "/api/estado", Cookie="centinela=mala")[0] == 403
    # otra web que apunte su dominio a 127.0.0.1, y otra web que intente enviar un formulario
    assert pide(puerto, "GET", "/api/estado", Host="malo.example", **dentro)[0] == 403
    assert pide(puerto, "POST", "/api/zonas", {}, **dentro)[0] == 403
    codigo, cab, _ = pide(puerto, "GET", f"/?clave={p.clave}")
    assert codigo == 303 and "HttpOnly; SameSite=Strict" in cab["Set-Cookie"]
    codigo, cab, html = pide(puerto, "GET", "/", **dentro)
    assert codigo == 200 and "default-src 'none'" in cab["Content-Security-Policy"] and "NONCE" not in html
    assert "innerHTML" not in html


def test_panel_de_punta_a_punta(web: tuple[Panel, int]) -> None:
    p, puerto = web
    cab = {"Cookie": f"centinela={p.clave}", "X_Centinela": "1"}

    def manda(ruta: str, d: Any) -> tuple[int, Any]:
        codigo, _, texto = pide(puerto, "POST", f"/api/{ruta}", d, **cab)
        return codigo, json.loads(texto)

    zonas = manda("zonas", {})[1]
    e = {"waf": "cloudflare", "siem": {"tipo": "cloudflare"}, "dominios": [z for z in zonas if z["id"] == TIENDA],
         "rutas": RUTAS, "sensibles": SENSIBLES, "aplicar": True}  # fmt: skip
    assert manda("prueba", e)[1]["peticiones"] > 100
    assert manda("prueba", {**e, "dominios": []}) == (422, {"error": "elige al menos un dominio"})
    assert manda("guarda", e)[0] == 200
    estado: dict[str, Any] = {}
    for _ in range(240):
        estado = json.loads(pide(puerto, "GET", "/api/estado", **cab)[2])
        if estado.get("propuestas"):
            break
        time.sleep(0.5)
    propuesta = estado["propuestas"][0]
    assert propuesta["dominio"] == "tienda.example" and propuesta["aplica"]
    assert manda("decide", {"id": propuesta["id"], "accion": "aplicar", "persona": ""})[0] == 422
    assert manda("decide", {"id": propuesta["id"], "accion": "aplicar", "persona": "ana"})[0] == 200
    assert len(p.cuenta.reglas[TIENDA]) == 1
    assert "demo" not in json.dumps(estado["servicios"])  # el token no vuelve al navegador
