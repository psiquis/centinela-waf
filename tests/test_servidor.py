from __future__ import annotations

import contextlib
import http.client
import json
import logging
import re
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from centinela import acceso as modulo_acceso
from centinela import api as modulo_api
from centinela.acceso import Acceso
from centinela.almacen import APROBADA, Almacen
from centinela.avisos import Consola, Remoto
from centinela.cli import main
from centinela.config import carga, lee_secretos
from centinela.errores import CentinelaError, ConfigError
from centinela.inventario import Inventario, config_soc
from centinela.modelo import Regla
from centinela.servicio import Centinela
from centinela.servidor import Soc, _contexto, comprueba_arranque, prepara_demo, sirve

CLAVE = "una clave bien larga"
TIENDA, CLIENTES = "a" * 32, "c" * 32
DATOS = {"saltos": [], "senales": {}, "medidas": {}, "cobertura": 1.0, "colateral_sup": 0.0, "motivo": ""}


class Navegador:
    def __init__(self, puerto: int, tls: ssl.SSLContext | None = None):
        self.puerto, self.tls, self.galleta = puerto, tls, ""

    def crudo(
        self, metodo: str, ruta: str, cuerpo: bytes | None = None, cab: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], str]:
        if self.tls:
            c: http.client.HTTPConnection = http.client.HTTPSConnection(
                "127.0.0.1", self.puerto, context=self.tls, timeout=60
            )
        else:
            c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=60)
        todas = {"Cookie": self.galleta, **(cab or {})}
        c.request(metodo, ruta, cuerpo, todas)
        r = c.getresponse()
        texto = r.read().decode()
        c.close()
        return r.status, dict(r.getheaders()), texto

    def get(self, ruta: str, **cab: str) -> tuple[int, Any]:
        codigo, _, texto = self.crudo("GET", ruta, cab={k.replace("_", "-"): v for k, v in cab.items()})
        return codigo, json.loads(texto)

    def post(self, ruta: str, cuerpo: Any = None, **cab: str) -> tuple[int, Any]:
        cabeceras = {"X-Centinela": "1", "Content-Type": "application/json"}
        cabeceras |= {k.replace("_", "-"): v for k, v in cab.items()}
        codigo, fuera, texto = self.crudo("POST", ruta, json.dumps(cuerpo or {}).encode(), cabeceras)
        if "Set-Cookie" in fuera:
            self.galleta = fuera["Set-Cookie"].split(";")[0]
        return codigo, json.loads(texto)

    def entra(self, usuario: str, clave: str) -> Navegador:
        assert self.post("/api/entrar", {"usuario": usuario, "clave": clave})[0] == 200
        return self


class Montaje:
    def __init__(self, soc: Soc, claves: dict[str, str], carpeta: Path):
        self.soc, self.claves, self.carpeta = soc, claves, carpeta
        self.puerto = soc.http.server_address[1]

    def nav(self, usuario: str = "") -> Navegador:
        n = Navegador(self.puerto)
        return n.entra(usuario, self.claves[usuario]) if usuario else n

    def bd(self) -> Almacen:
        return self.soc.api.cfg_viva.abre()


def espera(condicion: Any, segundos: float = 90) -> Any:
    fin = time.monotonic() + segundos
    while time.monotonic() < fin:
        if r := condicion():
            return r
        time.sleep(0.1)
    raise AssertionError("no ha ocurrido a tiempo")


# --- la demo entera, compartida por las pruebas de lectura y decisión --------------


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Montaje]:
    carpeta = tmp_path_factory.mktemp("demo")
    ruta, cuenta, claves = prepara_demo(carpeta, por_ventana=60)
    soc = Soc(ruta, ("127.0.0.1", 0), cuenta=cuenta)
    soc.arranca()
    m = Montaje(soc, claves, carpeta)
    ana = m.nav("admin")

    def lista() -> bool:
        cola = ana.get("/api/cola")[1]["propuestas"]
        return not soc.vigia.cargando and {"acme/tienda", "globex/blog"} <= {p["servicio"] for p in cola}

    try:
        espera(lista)
        yield m
    finally:
        soc.para()


def de(nav: Navegador, servicio: str) -> dict[str, Any]:
    return next(p for p in nav.get("/api/cola")[1]["propuestas"] if p["servicio"] == servicio and p["con_regla"])


def test_recorrido_completo_en_la_demo(demo: Montaje) -> None:
    admin, ana = demo.nav("admin"), demo.nav("ana")
    cola = admin.get("/api/cola")[1]["propuestas"]
    assert {p["cliente"] for p in cola} == {"acme", "globex"}
    assert [p["prioridad"] for p in cola] == sorted(p["prioridad"] for p in cola)

    tienda = de(ana, "acme/tienda")
    assert tienda["puede_aplicar"] and tienda["dominio"] == "tienda.example" and tienda["cliente_nombre"] == "ACME"
    pid = tienda["id"]
    assert ana.post(f"/api/propuesta/{pid}/asigna", {"usuario": "ana"}) == (200, {"ok": True, "asignada": "ana"})
    assert ana.post(f"/api/propuesta/{pid}/nota", {"texto": "lo miro <b>yo</b>"}) == (200, {"ok": True})
    codigo, r = ana.post(f"/api/propuesta/{pid}/decide", {"accion": "aplicar", "motivo": "escáner claro"})
    assert (codigo, r["estado"], r["aplicada"]) == (200, "aprobada", True) and r["caduca"] > time.time()
    assert [x["ref"] for x in demo.soc.cuenta.reglas[TIENDA]] == [f"centinela_{pid}"]

    detalle = ana.get(f"/api/propuesta/{pid}")[1]
    assert detalle["regla"]["waf"] == "cloudflare" and detalle["regla"]["cuerpo"] and detalle["aplicada"]
    assert [(n["usuario"], n["texto"]) for n in detalle["notas"]] == [("ana", "lo miro <b>yo</b>")]
    assert [x["accion"] for x in detalle["historial"]] == ["asignada", "aprobada", "aplicando", "aplicada"]
    assert detalle["puede_decidir"] and detalle["asignables"] == ["ana"] and not detalle["puede_aplicar"]

    blog = de(admin, "globex/blog")
    assert blog["waf"] == "aws" and not blog["puede_aplicar"]
    detalle = admin.get(f"/api/propuesta/{blog['id']}")[1]
    assert json.loads(detalle["regla"]["cuerpo"])["Action"] == {"Count": {}} and detalle["regla"]["avisos"]
    codigo, r = admin.post(f"/api/propuesta/{blog['id']}/decide", {"accion": "aplicar"})
    assert codigo == 422 and "Cloudflare" in r["error"]
    assert admin.post(f"/api/propuesta/{blog['id']}/decide", {"accion": "rechazar", "motivo": "es un backup"})[0] == 200
    assert not demo.soc.cuenta.reglas.get("b" * 32)


def test_sin_sesion_todo_es_401(demo: Montaje) -> None:
    n = demo.nav()
    for ruta in ("/api/sesion", "/api/cola", "/api/clientes", "/api/usuarios", "/api/auditoria",
                 "/api/propuesta/00000000", "/api/clientes/acme/conexiones", "/api/nada", "/otra"):  # fmt: skip
        assert n.get(ruta)[0] == 401, ruta
    for ruta in ("/api/salir", "/api/propuesta/00000000/decide", "/api/clientes", "/api/usuarios", "/"):
        assert n.post(ruta)[0] == 401, ruta
    for metodo in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        assert n.crudo(metodo, "/api/cola", cab={"X-Centinela": "1"})[0] == 401
    n.galleta = "centinela_soc=inventada"
    assert n.get("/api/cola")[0] == 401
    codigo, r = demo.nav().get("/api/salud")
    assert codigo == 200 and set(r) == {
        "ok",
        "atraso_maximo_minutos",
        "vigia",
        "servicios_ok",
        "servicios_con_error",
        "avisos_atascados",
        "reglas_pendientes_de_retirar",
    }  # sin sesión, solo cuentas: ningún nombre de cliente


def test_pagina_y_cabeceras(demo: Montaje) -> None:
    n = demo.nav()
    codigo, cab, html = n.crudo("GET", "/")
    assert codigo == 200 and "Centinela" in html and "NONCE" not in html
    nonce = cab["Content-Security-Policy"].split("script-src 'nonce-")[1].split("'")[0]
    assert "default-src 'none'" in cab["Content-Security-Policy"] and len(nonce) >= 16
    assert n.crudo("GET", "/")[1]["Content-Security-Policy"] != cab["Content-Security-Policy"]
    for respuesta in (cab, n.crudo("GET", "/api/cola")[1], n.crudo("GET", "/api/salud")[1]):
        assert respuesta["Cache-Control"] == "no-store" and respuesta["X-Frame-Options"] == "DENY"
        assert respuesta["X-Content-Type-Options"] == "nosniff" and respuesta["Referrer-Policy"] == "no-referrer"
    assert n.crudo("HEAD", "/")[2] == ""
    codigo, cab, texto = n.crudo("BREW", "/")
    assert codigo == 501 and json.loads(texto) == {"error": "petición no válida"} and "X-Frame-Options" in cab


def test_galleta_y_salir(demo: Montaje) -> None:
    n = demo.nav()
    cuerpo = json.dumps({"usuario": "ana", "clave": demo.claves["ana"]}).encode()
    codigo, cab, _ = n.crudo("POST", "/api/entrar", cuerpo, {"X-Centinela": "1", "Content-Type": "application/json"})
    assert codigo == 200 and "HttpOnly; SameSite=Strict; Path=/" in cab["Set-Cookie"]
    assert "Secure" not in cab["Set-Cookie"]
    n.galleta = cab["Set-Cookie"].split(";")[0]
    token = n.galleta
    assert n.get("/api/sesion")[1]["usuario"] == "ana"
    assert n.post("/api/salir") == (200, {"ok": True})
    n.galleta = token
    assert n.get("/api/sesion")[0] == 401


def test_sesion_describe_lo_que_se_puede(demo: Montaje) -> None:
    r = demo.nav("lucia").get("/api/sesion")[1]
    assert r["rol"] == "lectura" and r["permisos"] == {"decidir": False, "administrar": False} and r["demo"]
    assert r["clientes"] == [{"id": "globex", "nombre": "Globex", "activo": True}]
    assert "fichero" not in r["tipos_conexion"] and r["wafs"]["aws"] == {"nombre": "AWS WAF", "directo": False}


def test_aislamiento_entre_clientes(demo: Montaje) -> None:
    ana, admin = demo.nav("ana"), demo.nav("admin")
    ajena = de(admin, "globex/blog")["id"]
    cola = ana.get("/api/cola")[1]["propuestas"]
    assert cola and {p["cliente"] for p in cola} == {"acme"}
    assert ana.get("/api/cola?cliente=acme")[0] == 200
    for ruta in ("/api/cola?cliente=globex", "/api/cola?cliente=nadie", "/api/auditoria?cliente=globex",
                 f"/api/propuesta/{ajena}", "/api/propuesta/00000000"):  # fmt: skip
        assert ana.get(ruta)[0] == 404, ruta
    for accion, cuerpo in (("decide", {"accion": "rechazar"}), ("asigna", {"usuario": "ana"}), ("nota", {"texto": "x"}),
                           ("decide", {"accion": "borrar", "sobra": 1})):  # fmt: skip
        assert ana.post(f"/api/propuesta/{ajena}/{accion}", cuerpo)[0] == 404, accion
        # tampoco quien solo lee averigua que existe lo de otro
        suya = de(admin, "acme/tienda")["id"]
        assert demo.nav("lucia").post(f"/api/propuesta/{suya}/{accion}", cuerpo)[0] == 404
    assert [c["id"] for c in ana.get("/api/clientes")[1]["clientes"]] == ["acme"]
    auditoria = ana.get("/api/auditoria")[1]
    assert auditoria["administracion"] == [] and {x["cliente"] for x in auditoria["decisiones"]} <= {"acme"}
    assert admin.get("/api/cola?cliente=nadie")[0] == 404


def test_lectura_no_decide_y_analista_no_administra(demo: Montaje) -> None:
    lucia, ana = demo.nav("lucia"), demo.nav("ana")
    pid = de(lucia, "globex/blog")["id"]
    for accion, cuerpo in (("decide", {"accion": "aprobar"}), ("asigna", {"usuario": None}), ("nota", {"texto": "x"})):
        assert lucia.post(f"/api/propuesta/{pid}/{accion}", cuerpo)[0] == 403
    detalle = lucia.get(f"/api/propuesta/{pid}")[1]
    assert not detalle["puede_decidir"] and detalle["asignables"] == []
    for ruta in ("/api/clientes", "/api/clientes/acme", "/api/clientes/globex", "/api/clientes/acme/conexiones",
                 "/api/clientes/acme/conexiones/cf", "/api/clientes/acme/conexiones/cf/prueba",
                 "/api/clientes/acme/zonas", "/api/clientes/acme/servicios", "/api/clientes/acme/servicios/tienda",
                 "/api/usuarios", "/api/usuarios/ana"):  # fmt: skip
        assert ana.post(ruta, {"activo": False})[0] == 403, ruta
        assert lucia.post(ruta)[0] == 403
    assert ana.get("/api/usuarios")[0] == 403 and ana.get("/api/clientes/acme/conexiones")[0] == 403
    clientes = ana.get("/api/clientes")[1]["clientes"]
    assert "config" not in clientes[0]["servicios"][0]


def test_salud_de_clientes_y_filtros(demo: Montaje) -> None:
    admin = demo.nav("admin")
    clientes = {c["id"]: c for c in admin.get("/api/clientes")[1]["clientes"]}
    servicios = {s["nombre"]: s for c in clientes.values() for s in c["servicios"]}
    assert servicios["acme/tienda"]["estado"] in ("bien", "atrasado") and servicios["acme/tienda"]["aplica"]
    assert servicios["globex/blog"]["historico_pct"] >= 99 and not servicios["globex/blog"]["aplica"]
    assert servicios["globex/blog"]["config"]["waf"] == "aws"
    una = admin.get("/api/cola?prioridad=1&cliente=acme&estado=aprobada")[1]["propuestas"]
    assert all(p["prioridad"] == 1 and p["estado"] == "aprobada" for p in una)
    for mala in ("prioridad=9", "prioridad=x", "estado=otro"):
        assert admin.get(f"/api/cola?{mala}")[0] == 400
    assert admin.get("/api/auditoria?desde=ayer")[0] == 400
    vacia = admin.get("/api/auditoria?desde=9999999999")[1]
    assert (vacia["decisiones"], vacia["administracion"], vacia["total_decisiones"]) == ([], [], 0)
    altas = admin.get("/api/auditoria?cliente=acme")[1]["administracion"]
    assert {x["objeto"] for x in altas} >= {"cliente:acme", "conexion:acme/cf", "servicio:acme/tienda"}
    assert not any("globex" in x["objeto"] for x in altas)


def test_lo_que_se_exige_para_cambiar_algo(demo: Montaje) -> None:
    ana = demo.nav("ana")
    ruta = f"/api/propuesta/{de(ana, 'acme/tienda')['id']}/nota"
    json_ = {"X-Centinela": "1", "Content-Type": "application/json"}
    assert ana.crudo("POST", ruta, b"{}", {"Content-Type": "application/json"})[0] == 403
    assert ana.crudo("POST", ruta, b"{}", {"X-Centinela": "1", "Content-Type": "text/plain"})[0] == 415
    assert ana.crudo("POST", ruta, b" " * 200_001, json_)[0] == 413
    for malo in (b"[]", b'"x"', b"{", b'{"texto": NaN}', b'{"texto": "\\ud800"}', b"[" * 100_000, b"\xff"):
        assert ana.crudo("POST", ruta, malo, json_)[0] == 400, malo[:20]
    assert ana.crudo("PUT", ruta, b"{}", json_)[0] == 405
    assert ana.crudo("POST", ruta, b"{}", {**json_, "Content-Length": "-1"})[0] == 400
    assert ana.post(ruta, {"texto": "a" * 2001})[0] == 422
    assert ana.post(ruta, {"texto": 5})[0] == 422
    assert ana.post(ruta.replace("nota", "decide"), {"accion": "aprobar", "motivo": "a" * 501})[0] == 422
    assert ana.post(ruta.replace("nota", "asigna"), {})[0] == 422
    fantasma = ana.post(ruta.replace("nota", "asigna"), {"usuario": "nadie"})
    ajeno = ana.post(ruta.replace("nota", "asigna"), {"usuario": "lucia"})
    assert fantasma == ajeno and fantasma[0] == 422


def test_identificadores_de_la_direccion(demo: Montaje) -> None:
    admin = demo.nav("admin")
    for ruta in ("/api/propuesta/..%2f..", "/api/propuesta/1'%20OR%201=1", "/api/clientes/A/conexiones",
                 "/api/clientes/..%2fx/conexiones", "/api/clientes/local/conexiones"):  # fmt: skip
        assert admin.get(ruta)[0] == 404, ruta
    assert admin.post("/api/usuarios/%27%3B--", {"activo": False})[0] == 404


@pytest.mark.parametrize("host", ["malo.example", "127.0.0.1", "127.0.0.1:1", ""])
def test_host_ajeno(demo: Montaje, host: str) -> None:
    n = demo.nav()
    cuerpo = json.dumps({"usuario": "ana", "clave": demo.claves["ana"]}).encode()
    cab = {"Host": host, "X-Centinela": "1", "Content-Type": "application/json"}
    for metodo, ruta, datos in (("GET", "/", None), ("GET", "/api/salud", None), ("POST", "/api/entrar", cuerpo)):
        codigo, fuera, _ = n.crudo(metodo, ruta, datos, cab)
        assert codigo == 403 and "Set-Cookie" not in fuera


# --- un servidor pequeño y propio para las pruebas que cambian cosas ---------------


def monta(tmp_path: Path, *, extra: str = "", arranca: bool = False, **opciones: Any) -> Montaje:
    ruta = tmp_path / "centinela.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/soc.db"\nred = {{ permitidos = ["127.0.0.1"] }}\n{extra}')
    soc = Soc(ruta, ("127.0.0.1", 0), **opciones)
    if arranca:
        soc.arranca()
    else:
        soc._hilo.start()
    bd = soc.api.cfg_viva.abre()
    inv, acceso = Inventario(bd), Acceso(bd)
    inv.alta_cliente("acme", "ACME")
    acceso.alta_usuario("admin", CLAVE, "admin")
    acceso.alta_usuario("ana", CLAVE, "analista", ["acme"])
    bd.cierra()
    return Montaje(soc, {"admin": CLAVE, "ana": CLAVE}, tmp_path)


@pytest.fixture
def soc(tmp_path: Path) -> Iterator[Montaje]:
    m = monta(tmp_path)
    yield m
    m.soc.para()


SPLUNK = {"id": "siem", "tipo": "splunk", "datos": {"url": "https://siem.example.com"}, "secreto": "token-muy-secreto"}


def test_cambiar_la_direccion_exige_el_secreto(soc: Montaje, monkeypatch: Any) -> None:
    admin = soc.nav("admin")
    ruta, env = "/api/clientes/acme/conexiones", soc.carpeta / "secretos.env"
    assert admin.post(ruta, {**SPLUNK, "secreto": None})[0] == 422
    assert admin.post(ruta, SPLUNK) == (200, {"ok": True, "id": "siem"})
    codigo, r = admin.get(ruta)
    assert r["conexiones"] == [{"id": "siem", "tipo": "splunk", "datos": {"url": "https://siem.example.com"},
                                "activo": True, "tiene_secreto": True, "servicios": []}]  # fmt: skip
    assert "token-muy-secreto" not in json.dumps(r) and "CENT_" not in json.dumps(r)

    for datos in (
        {"url": "https://otro.example"},
        {"url": "https://siem.example.com", "permitir_http": True},
    ):
        codigo, r = admin.post(f"{ruta}/siem", {"datos": datos})
        assert codigo == 422 and "secreto" in r["error"]
    assert admin.get(ruta)[1]["conexiones"][0]["datos"] == {"url": "https://siem.example.com"}
    assert admin.post(f"{ruta}/siem", {"datos": {"url": "https://siem.example.com", "espera": 30}})[0] == 200
    assert lee_secretos(env.with_name("centinela.toml"))["CENT_ACME_SIEM"] == "token-muy-secreto"

    nuevo = {"datos": {"url": "https://otro.example"}, "secreto": "otro-token-secreto"}
    assert admin.post(f"{ruta}/siem", nuevo)[0] == 200
    assert "CENT_ACME_SIEM=otro-token-secreto" in env.read_text() and env.stat().st_mode & 0o077 == 0
    assert admin.post(f"{ruta}/siem", {"secreto": " "})[0] == 422
    assert admin.post(f"{ruta}/siem", {"secreto": "a\nb"})[0] == 422
    assert admin.post(f"{ruta}/siem", {"activo": False})[0] == 200

    # si la variable viene del entorno, desde la web no se puede mandar a otro sitio
    monkeypatch.setenv("CENT_ACME_SIEM", "del-entorno-123")
    codigo, r = admin.post(f"{ruta}/siem", nuevo | {"datos": {"url": "https://malo.example"}})
    assert codigo == 422 and "entorno" in r["error"] and "del-entorno-123" not in r["error"]


def test_ficheros_del_servidor(soc: Montaje) -> None:
    admin = soc.nav("admin")
    ruta = "/api/clientes/acme/conexiones"
    codigo, r = admin.post(ruta, {"id": "f", "tipo": "fichero", "datos": {"ruta": "/etc/passwd"}})
    assert codigo == 422 and "fichero" in r["error"]
    bd = soc.bd()
    Inventario(bd).alta_conexion("acme", "viejo", "fichero", {"ruta": "/var/log/waf.jsonl"})
    bd.cierra()
    assert admin.get(ruta)[1]["conexiones"][0]["datos"] == {"ruta": "waf.jsonl"}
    assert admin.post(f"{ruta}/viejo", {"datos": {"ruta": "/etc/passwd"}})[0] == 422
    codigo, r = admin.post(f"{ruta}/viejo/prueba")
    assert codigo == 422 and "/var" not in r["error"]

    (soc.carpeta / "ca").mkdir()
    (soc.carpeta / "ca" / "mala.pem").write_text("no es un certificado")
    certificado(soc.carpeta / "ca", "buena.pem", "buena.key")
    (soc.carpeta / "fuera.pem").write_bytes((soc.carpeta / "ca" / "buena.pem").read_bytes())
    con = {**SPLUNK, "datos": {"url": "https://siem.example.com"}}
    for ca in ("../fuera.pem", str(soc.carpeta / "fuera.pem"), "/etc/passwd", "..", "no-existe.pem", "mala.pem", 5):
        codigo, r = admin.post(ruta, {**con, "datos": {**con["datos"], "ca": ca}})
        assert codigo == 422 and str(soc.carpeta) not in r["error"], ca
    assert admin.post(ruta, {**con, "datos": {**con["datos"], "ca": "buena.pem"}})[0] == 200
    datos = next(c for c in admin.get(ruta)[1]["conexiones"] if c["id"] == "siem")["datos"]
    assert datos["ca"] == "buena.pem"
    assert admin.post(f"{ruta}/siem", {"datos": datos})[0] == 200  # lo mismo no es un cambio de destino
    codigo, r = admin.post(f"{ruta}/siem", {"datos": {"url": datos["url"]}})
    assert codigo == 422 and "secreto" in r["error"]


def certificado(carpeta: Path, cert: str, clave: str) -> None:
    orden = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1", "-out", str(carpeta / cert), "-keyout", str(carpeta / clave)]  # fmt: skip
    subprocess.run(orden, check=True, capture_output=True)


def test_alta_completa_y_auditoria(soc: Montaje) -> None:
    admin = soc.nav("admin")
    avisos = [{"tipo": "slack", "url": "https://hooks.example/T0/secreto-del-gancho", "firma": "clave-de-firma"}]
    alta = {"id": "nuevo", "nombre": "Cliente nuevo", "contacto": "x@nuevo.example", "usar_llm": False}
    assert admin.post("/api/clientes", alta | {"avisos": avisos}) == (200, {"ok": True, "id": "nuevo"})
    assert admin.post("/api/clientes", alta)[0] == 422
    assert admin.post("/api/clientes", {"id": "Mal", "nombre": "x"})[0] == 422
    assert admin.post("/api/clientes", {"id": "otro", "nombre": "x", "usar_llm": "no"})[0] == 422
    assert admin.post("/api/clientes", {"id": "otro", "nombre": "x" * 101})[0] == 422
    assert admin.post("/api/clientes/nadie", {"nombre": "x"})[0] == 404

    conexiones = "/api/clientes/nuevo/conexiones"
    assert admin.post(conexiones, SPLUNK)[0] == 200
    servicio = {"id": "web", "waf": "akamai", "conexion": "siem", "dominio": "www.nuevo.example",
                "fuente": {"consulta": "search index=waf"}}  # fmt: skip
    for malo in ({"waf": "x"}, {"conexion": "nada"}, {"conexion": "../x"}, {"dominio": "a" * 254},
                 {"fuente": {"consulta": "search a", "url": "https://mal.example"}}, {"inventada": 1}):  # fmt: skip
        assert admin.post("/api/clientes/nuevo/servicios", servicio | malo)[0] in (404, 422), malo
    assert admin.post("/api/clientes/nuevo/servicios", servicio) == (
        200,
        {"ok": True, "id": "web", "nombre": "nuevo/web"},
    )
    assert admin.post("/api/clientes/nuevo/servicios/web", {"ventana_minutos": 15})[0] == 200
    assert admin.post("/api/clientes/nuevo/servicios/web", {"ventana_minutos": 7})[0] == 422
    assert admin.post(f"{conexiones}/siem", {"activo": False})[0] == 422  # la usa un servicio
    assert admin.post("/api/clientes/nuevo/servicios/web", {"activo": False})[0] == 200
    assert admin.post("/api/clientes/nuevo", {"activo": False})[0] == 200

    usuario = {"nombre": "leo@soc", "clave": "otra clave bien larga", "rol": "lectura", "clientes": ["nuevo"]}
    assert admin.post("/api/usuarios", usuario) == (200, {"ok": True, "nombre": "leo@soc"})
    assert admin.post("/api/usuarios", usuario)[0] == 422
    assert admin.post("/api/usuarios", usuario | {"nombre": "b", "clave": "corta"})[0] == 422
    assert admin.post("/api/usuarios", usuario | {"nombre": "b", "clientes": [1]})[0] == 422
    assert admin.post("/api/usuarios/leo%40soc", {"rol": "analista", "clave": "clave cambiada ya"})[0] == 200
    assert admin.post("/api/usuarios/leo%40soc", {"activo": False})[0] == 200
    assert admin.post("/api/usuarios/nadie", {"activo": False})[0] == 404
    leo = next(u for u in admin.get("/api/usuarios")[1]["usuarios"] if u["nombre"] == "leo@soc")
    assert leo == {"nombre": "leo@soc", "rol": "analista", "clientes": ["nuevo"], "activo": False,
                   "bloqueado": False, "bloqueado_hasta": None}  # fmt: skip

    registro = admin.get("/api/auditoria")[1]["administracion"]
    hechos = {(x["accion"], x["objeto"]) for x in registro if x["usuario"] == "admin"}
    assert hechos >= {
        ("alta", "cliente:nuevo"), ("alta", "conexion:nuevo/siem"), ("alta", "servicio:nuevo/web"),
        ("cambio", "servicio:nuevo/web"), ("baja", "servicio:nuevo/web"), ("baja", "cliente:nuevo"),
        ("alta", "usuario:leo@soc"), ("cambio de clave", "usuario:leo@soc"), ("baja", "usuario:leo@soc"),
    }  # fmt: skip
    # Primero el WAL y después la base: SQLite puede borrar el WAL (y el -shm, sin datos) entre medias.
    disco = b""
    for nombre in ("soc.db-wal", "soc.db"):
        with contextlib.suppress(FileNotFoundError):
            disco += (soc.carpeta / nombre).read_bytes()
    crudo = json.dumps(registro) + disco.decode("latin-1")
    for secreto in ("token-muy-secreto", "secreto-del-gancho", "clave-de-firma", "clave cambiada ya"):
        assert secreto not in crudo


def test_un_cambio_que_falla_no_deja_nada(soc: Montaje, monkeypatch: Any, caplog: Any) -> None:
    # montado en marcha: la traza del registro enseña líneas de código, no valores
    mensaje = "-".join(["/ruta/privada", "no", "debe", "salir"])

    def rompe(*_: Any) -> None:
        raise OSError(mensaje)

    monkeypatch.setattr(modulo_api, "escribe_secreto", rompe)
    admin = soc.nav("admin")
    codigo, r = admin.post("/api/clientes/acme/conexiones", SPLUNK)
    assert (codigo, r) == (500, {"error": "error interno"})
    assert "OSError" in caplog.text and mensaje not in caplog.text
    assert admin.get("/api/clientes/acme/conexiones")[1] == {"conexiones": []}
    assert not [x for x in admin.get("/api/auditoria")[1]["administracion"] if x["objeto"].startswith("conexion")]


def test_secretos_del_servidor_no_se_pisan(tmp_path: Path) -> None:
    m = monta(tmp_path, extra='[cloudflare]\nsecreto_env = "CENT_ACME_CF"\n')
    try:
        con = {"id": "cf", "tipo": "cloudflare", "secreto": "token-cf-123"}
        codigo, r = m.nav("admin").post("/api/clientes/acme/conexiones", con)
        assert codigo == 422 and "del propio servidor" in r["error"]
    finally:
        m.soc.para()


def test_prueba_y_zonas(soc: Montaje, servidor: Any) -> None:
    admin = soc.nav("admin")
    base = "/api/clientes/acme"
    servidor.responde = lambda p: (200, {"result": [{"id": TIENDA, "name": "a.example", "plan": None}]})
    cf = {"id": "cf", "tipo": "cloudflare", "datos": {"url": servidor.url}, "secreto": "token-cf-123"}
    assert admin.post(f"{base}/conexiones", cf)[0] == 200
    codigo, r = admin.post(f"{base}/zonas", {"conexion": "cf"})
    assert r == {"zonas": [{"id": TIENDA, "nombre": "a.example", "plan": "free"}]}
    assert admin.post(f"{base}/conexiones/cf/prueba") == (200, {"ok": True, "zonas": 1})
    # lo que conteste el servidor de enfrente no devuelve el token a la pantalla
    servidor.responde = lambda p: (200, {"errors": [{"message": "mal token-cf-123"}]})
    config = {"waf": "cloudflare", "zona": TIENDA}
    codigo, r = admin.post(f"{base}/conexiones/cf/prueba", {"config": config})
    assert codigo == 502 and "token-cf-123" not in r["error"] and "registro del servidor" in r["error"]

    servidor.responde = lambda p: (200, {"result": {"ip": "1", "metodo": "GET", "ruta": "/", "estado": 200}})
    splunk = {"id": "s", "tipo": "splunk", "datos": {"url": servidor.url}, "secreto": "tok-splunk-1"}
    assert admin.post(f"{base}/conexiones", splunk)[0] == 200
    assert admin.post(f"{base}/conexiones/s/prueba")[0] == 422
    config = {"waf": "aws", "fuente": {"consulta": "search index=waf"}}
    codigo, r = admin.post(f"{base}/conexiones/s/prueba", {"config": config})
    assert (codigo, r["peticiones"], r["ilegibles"], r["minutos"]) == (200, 1, 0, 10)
    assert admin.post(f"{base}/servicios", {"id": "web", "conexion": "s", **config})[0] == 200
    assert admin.post(f"{base}/conexiones/s/prueba", {"servicio": "web"})[0] == 200
    assert admin.post(f"{base}/conexiones/s/prueba")[0] == 200
    assert admin.post(f"{base}/zonas", {"conexion": "s"})[0] == 422
    assert admin.post(f"{base}/zonas", {"conexion": "nada"})[0] == 404


def test_ultimo_admin(soc: Montaje) -> None:
    admin = soc.nav("admin")
    for cambio in ({"activo": False}, {"rol": "lectura"}):
        codigo, r = admin.post("/api/usuarios/admin", cambio)
        assert codigo == 422 and "último administrador" in r["error"]
    bd = soc.bd()
    with pytest.raises(CentinelaError, match="último"):
        Acceso(bd).desactiva("admin")
    bd.cierra()
    assert admin.post("/api/usuarios/ana", {"rol": "admin"})[0] == 200
    assert admin.post("/api/usuarios/admin", {"rol": "lectura"})[0] == 200
    assert admin.get("/api/usuarios")[0] == 403


def test_respuesta_identica_bloqueo_y_desbloqueo(soc: Montaje) -> None:
    n = soc.nav()
    mala = {"clave": "mala mala mala"}
    existe = n.post("/api/entrar", mala | {"usuario": "ana"})
    assert (
        existe == n.post("/api/entrar", mala | {"usuario": "nadie"}) == (401, {"error": "usuario o clave incorrectos"})
    )
    assert n.post("/api/entrar", {"usuario": "ana"})[0] == 422
    for _ in range(4):
        n.post("/api/entrar", mala | {"usuario": "ana"})
    assert n.post("/api/entrar", {"usuario": "ana", "clave": CLAVE}) == existe  # bloqueada
    admin = soc.nav("admin")
    ana = next(u for u in admin.get("/api/usuarios")[1]["usuarios"] if u["nombre"] == "ana")
    assert ana["bloqueado"] and ana["bloqueado_hasta"] > time.time()
    assert admin.post("/api/usuarios/ana", {"desbloquear": True})[0] == 200
    assert n.post("/api/entrar", {"usuario": "ana", "clave": CLAVE})[0] == 200


def test_limite_por_ip(soc: Montaje) -> None:
    n = soc.nav()
    for i in range(10):
        # sin --detras-de-proxy, la cabecera no cambia quién es
        cab = {"X_Forwarded_For": f"10.0.0.{i}"}
        assert n.post("/api/entrar", {"usuario": "u", "clave": "x"}, **cab)[0] == 401
    codigo, r = n.post("/api/entrar", {"usuario": "u", "clave": "x"}, X_Forwarded_For="10.9.9.9")
    assert codigo == 429 and "espera" in r["error"]
    # los fallos de otros desde la misma dirección no dejan fuera a quien acierta
    assert n.post("/api/entrar", {"usuario": "admin", "clave": CLAVE})[0] == 200


def test_detras_de_proxy(tmp_path: Path) -> None:
    m = monta(tmp_path, proxy=True, nombres=["soc.example.com"])
    try:
        n = m.nav()
        desde = {"X_Forwarded_For": "6.6.6.6, 10.0.0.1"}
        for _ in range(10):
            assert n.post("/api/entrar", {"usuario": "x", "clave": "x"}, **desde)[0] == 401
        # cuenta el último salto: lo de delante lo puede escribir cualquiera
        assert n.post("/api/entrar", {"usuario": "x", "clave": "x"}, X_Forwarded_For="7.7.7.7, 10.0.0.1")[0] == 429
        datos = {"usuario": "admin", "clave": CLAVE}
        cab = {"Host": "soc.example.com", "X-Forwarded-For": "10.0.0.2", "X-Centinela": "1",
               "Content-Type": "application/json"}  # fmt: skip
        codigo, fuera, _ = n.crudo("POST", "/api/entrar", json.dumps(datos).encode(), cab)
        assert codigo == 200 and fuera["Set-Cookie"].endswith("; Secure")
        assert n.crudo("GET", "/", cab={"Host": "otro.example.com"})[0] == 403
    finally:
        m.soc.para()


def test_dos_calculos_de_clave_a_la_vez_como_mucho(monkeypatch: Any) -> None:
    dentro, maximo, cerrojo = [0], [0], threading.Lock()

    def lento(*_: Any, **__: Any) -> bytes:
        with cerrojo:
            dentro[0] += 1
            maximo[0] = max(maximo[0], dentro[0])
        time.sleep(0.05)
        with cerrojo:
            dentro[0] -= 1
        return b"x"

    monkeypatch.setattr(modulo_acceso.hashlib, "scrypt", lento)
    hilos = [threading.Thread(target=modulo_acceso._scrypt, args=("c", b"s", 2, 1, 1)) for _ in range(8)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    assert maximo[0] == 2


def test_error_imprevisto_no_cuenta_nada(soc: Montaje, monkeypatch: Any, caplog: Any) -> None:
    mensaje = "-".join(["/ruta/privada", "no", "debe", "salir"])

    def rompe(*_: Any, **__: Any) -> Any:
        raise RuntimeError(mensaje)

    ana = soc.nav("ana")
    monkeypatch.setattr(Almacen, "cola", rompe)
    with caplog.at_level(logging.ERROR):
        assert ana.get("/api/cola") == (500, {"error": "error interno"})
    assert "RuntimeError" in caplog.text and mensaje not in caplog.text


def test_fallo_de_un_canal_se_ve_en_la_salud_y_no_se_repite(soc: Montaje, monkeypatch: Any) -> None:
    admin = soc.nav("admin")
    avisos = [
        {"tipo": "webhook", "url": "https://bien.example/x"},
        {"tipo": "slack", "url": "https://mal.example/secreto-del-gancho"},
    ]
    assert admin.post("/api/clientes/acme", {"avisos": avisos})[0] == 200
    assert admin.post("/api/clientes/acme", {"avisos": [{"tipo": "teams"}]})[0] == 422
    assert admin.post("/api/clientes/acme", {"avisos": [{"tipo": "slack", "permitir_http": True}]})[0] == 422
    assert admin.post("/api/clientes/acme", {"avisos": [{"tipo": "slack", "url": "http://x.example/s"}]})[0] == 422
    assert admin.post("/api/clientes/acme", {"avisos": [{"tipo": "slack", "url_env": "X"}]})[0] == 422
    assert admin.post("/api/clientes/acme", {"avisos": [{"tipo": "slack", "url": "https://[x"}]})[0] == 422
    # sin tocar la url, se mantiene
    assert admin.post("/api/clientes/acme", {"avisos": [{"tipo": "slack"}, {"tipo": "webhook"}]})[0] == 200
    cliente = admin.get("/api/clientes")[1]["clientes"][0]
    assert [(a["tipo"], a["configurado"]) for a in cliente["avisos"]] == [("slack", True), ("webhook", True)]
    assert cliente["salud"] == {"ok": True, "avisos": []}
    assert "secreto-del-gancho" not in json.dumps(cliente)

    enviados: list[str] = []

    def envia(self: Remoto, p: Any, regla: Any) -> None:
        if self.tipo == "slack" and "slack" not in enviados:
            enviados.append("slack")
            raise CentinelaError("mal.example ha respondido 500")
        enviados.append(self.tipo)

    monkeypatch.setattr(Remoto, "envia", envia)
    monkeypatch.setattr(Consola, "envia", lambda *_: enviados.append("consola"))
    bd = soc.bd()
    bd.crea_propuesta("acme/web", 600, "sin_regla", "f", None, DATOS, cliente="acme")
    inv = Inventario(bd)
    inv.alta_conexion("acme", "logs", "fichero", {"ruta": "x"})
    inv.alta_servicio("acme", "web", {"conexion": "logs", "waf": "aws"})

    def central() -> Centinela:
        cfg, entorno = soc.soc.api.cfg_viva.lee(bd)
        return Centinela(cfg, entorno, almacen=bd)

    assert central().avisa() == 1 and enviados == ["consola", "slack", "webhook"]
    salud = admin.get("/api/clientes")[1]["clientes"][0]["salud"]
    assert not salud["ok"] and salud["avisos"][0]["tipo"] == "slack" and "500" in salud["avisos"][0]["error"]
    visto = soc.nav("ana").get("/api/clientes")[1]["clientes"][0]["salud"]["avisos"]
    assert visto[0]["error"] == "el aviso no se está entregando"

    enviados.clear()
    enviados.append("slack")
    assert central().avisa() == 0 and enviados == ["slack", "slack"]  # solo el que faltaba
    assert admin.get("/api/clientes")[1]["clientes"][0]["salud"]["avisos"] == []
    bd.cierra()

    # mal configurado también se ve, aunque no haya nada que enviar
    env = soc.carpeta / "secretos.env"
    env.write_text("\n".join(x for x in env.read_text().split("\n") if "SLACK" not in x))
    salud = admin.get("/api/clientes")[1]["clientes"][0]["salud"]
    assert [a["tipo"] for a in salud["avisos"]] == ["slack"]


def test_aprobada_antes_de_avisar_y_caducidad(tmp_path: Path, monkeypatch: Any) -> None:
    ruta = tmp_path / "c.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/c.db"\n')
    bd = Almacen(tmp_path / "c.db")
    inv = Inventario(bd)
    inv.alta_cliente("acme", "ACME")
    inv.alta_conexion("acme", "logs", "fichero", {"ruta": "x"})
    inv.alta_servicio("acme", "web", {"conexion": "logs", "waf": "aws"})
    enviados: list[tuple[str, bool]] = []
    monkeypatch.setattr(Consola, "envia", lambda _, p, regla: enviados.append((p["estado"], regla is not None)))
    c = Centinela(config_soc(carga(ruta), bd), {}, almacen=bd)
    regla = Regla.de({"asn": 64500})
    a = bd.crea_propuesta("acme/web", 600, "con_regla", "f", regla, DATOS, cliente="acme")
    b = bd.crea_propuesta("acme/web", 600, "con_regla", "g", regla, DATOS, cliente="acme")
    bd.revisa(a, APROBADA, "ana", "", 100)
    bd.revisa(b, "rechazada", "ana", "")
    assert c.avisa() == 0 and enviados == [("aprobada", True)]
    assert bd.caduca_aprobadas(200) == [a] and c.avisa() == 0
    assert enviados[-1] == ("caducada", False)


def test_el_vigia_carga_el_historico_fuera_de_la_peticion(tmp_path: Path, servidor: Any) -> None:
    pedidas: list[str] = []
    servidor.responde = lambda p: pedidas.append(p["ruta"]) or (400, {})
    m = monta(tmp_path, arranca=True)
    try:
        admin = m.nav("admin")
        assert m.soc.vigia.vivo()
        splunk = {"id": "s", "tipo": "splunk", "datos": {"url": servidor.url}, "secreto": "tok-splunk-1"}
        assert admin.post("/api/clientes/acme/conexiones", splunk)[0] == 200
        nuevo = {"id": "web", "conexion": "s", "waf": "aws", "fuente": {"consulta": "search index=waf"}}
        assert admin.post("/api/clientes/acme/servicios", nuevo)[0] == 200

        def servicio() -> Any:
            s = admin.get("/api/clientes")[1]["clientes"][0]["servicios"][0]
            return s if s["estado"] == "error" else None

        s = espera(servicio, 20)
        assert "400" in s["error"] and pedidas
        assert m.nav("ana").get("/api/clientes")[1]["clientes"][0]["servicios"][0]["error"].startswith("no se está")
        codigo, salud = m.nav().get("/api/salud")
        assert codigo == 200 and not salud["ok"] and salud["servicios_con_error"] == 1 and "servicios" not in salud
        assert [x["nombre"] for x in m.nav("ana").get("/api/salud")[1]["servicios"]] == ["acme/web"]
    finally:
        m.soc.para()
    assert not m.soc.vigia.vivo()


def test_mi_clave(soc: Montaje) -> None:
    ana, otra = soc.nav("ana"), soc.nav("ana")
    nueva = "mi clave nueva y larga"
    assert soc.nav().post("/api/mi-clave", {"actual": CLAVE, "nueva": nueva})[0] == 401
    codigo, r = ana.post("/api/mi-clave", {"actual": "no es esta clave", "nueva": nueva})
    assert codigo == 422 and "actual" in r["error"]
    codigo, r = ana.post("/api/mi-clave", {"actual": CLAVE, "nueva": "corta"})
    assert codigo == 422 and "12" in r["error"]
    assert ana.post("/api/mi-clave", {"actual": CLAVE, "nueva": nueva, "usuario": "admin"})[0] == 422
    assert otra.get("/api/sesion")[0] == 200

    assert ana.post("/api/mi-clave", {"actual": CLAVE, "nueva": nueva}) == (200, {"ok": True})
    assert ana.get("/api/sesion")[0] == 200 and otra.get("/api/sesion")[0] == 401
    assert soc.nav().post("/api/entrar", {"usuario": "ana", "clave": CLAVE})[0] == 401
    assert soc.nav().post("/api/entrar", {"usuario": "ana", "clave": nueva})[0] == 200
    assert soc.nav("admin").get("/api/sesion")[0] == 200
    registro = soc.nav("admin").get("/api/auditoria")[1]["administracion"]
    assert ("ana", "cambio de clave", "usuario:ana") in {(x["usuario"], x["accion"], x["objeto"]) for x in registro}
    assert nueva not in json.dumps(registro)


def test_mi_clave_cuenta_para_el_bloqueo(soc: Montaje) -> None:
    ana = soc.nav("ana")
    for _ in range(5):
        assert ana.post("/api/mi-clave", {"actual": "mala de verdad", "nueva": "otra clave bien larga"})[0] == 422
    assert ana.post("/api/mi-clave", {"actual": CLAVE, "nueva": "otra clave bien larga"})[0] == 422


def test_el_servidor_no_escribe_alertas_en_su_salida(tmp_path: Path, capsys: Any) -> None:
    bd = Almacen(tmp_path / "s.db")
    Inventario(bd).alta_cliente("acme", "ACME", avisos=[{"tipo": "consola"}])
    base = carga_soc(tmp_path)
    cfg = config_soc(base, bd)
    bd.crea_propuesta("acme/web", 0, "sin_regla", "[]", None, DATOS | {"motivo": "prueba"}, cliente="acme")
    pid = bd.propuestas()[0]["id"]
    assert Centinela(cfg, {}, almacen=bd, consola=False)._canales_de("acme") == []
    assert Centinela(cfg, {}, almacen=bd, consola=False)._entrega(bd.propuesta(pid), set())
    assert capsys.readouterr().out == ""
    assert len(Centinela(cfg, {}, almacen=bd)._canales_de("acme")) == 2
    bd.cierra()


def test_la_pagina_no_tiene_nada_en_linea() -> None:
    html = resources.files("centinela").joinpath("soc.html").read_text(encoding="utf-8")
    for prohibido in ("innerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert prohibido not in html, prohibido
    assert not re.search(r"""\sstyle\s*=\s*["']""", html)
    assert not re.search(r"""\son[a-z]+\s*=\s*["']""", html)
    assert html.count('nonce="NONCE"') == 2


def test_la_pagina_servida_es_el_panel(demo: Montaje) -> None:
    _, cab, html = demo.nav().crudo("GET", "/")
    nonce = cab["Content-Security-Policy"].split("script-src 'nonce-")[1].split("'")[0]
    assert "NONCE" not in html and html.count(f'nonce="{nonce}"') == 2
    assert "Cambiar mi clave" in html


# --- arranque ----------------------------------------------------------------------


@pytest.mark.parametrize(("host", "cert", "nombres", "texto"), [
    ("0.0.0.0", None, ["soc.example.com"], "en claro"), ("10.0.0.5", None, [], "en claro"),
    ("soc.example.com", None, [], "en claro"), ("::", None, [], "en claro"),
    ("127.0.0.1", "c.pem", [], "juntos"), ("127.0.0.1", None, ["http://x/"], "solo el nombre"),
])  # fmt: skip
def test_arranque_rechazado(host: str, cert: str | None, nombres: list[str], texto: str) -> None:
    with pytest.raises(ConfigError, match=texto):
        comprueba_arranque(host, cert, None, nombres, False)


def test_arranque_admitido() -> None:
    for host in ("127.0.0.1", "::1", "localhost"):
        comprueba_arranque(host, None, None, [], False)
    comprueba_arranque("0.0.0.0", "c", "k", ["soc.example.com"], False)
    comprueba_arranque("10.0.0.5", None, None, [], True)
    with pytest.raises(ConfigError, match="--nombre"):
        comprueba_arranque("0.0.0.0", None, None, [], True)


def test_cli_del_servidor(tmp_path: Path, capsys: Any) -> None:
    local = tmp_path / "local.toml"
    local.write_text('[servicios.t]\nwaf = "aws"\n[servicios.t.fuente]\ntipo = "fichero"\nruta = "x"\n')
    soc = tmp_path / "soc.toml"
    soc.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/s.db"\n')
    for argv, texto in (
        (["-c", str(soc), "servidor", "--escucha", "0.0.0.0:0"], "en claro"),
        (["-c", str(soc), "servidor", "--escucha", "8765"], "dirección:puerto"),
        (["-c", str(local), "servidor", "--escucha", "127.0.0.1:0"], "modo SOC"),
        (["-c", str(soc), "servidor", "--cert", "no", "--clave", "no"], "certificado"),
    ):
        assert main(argv) == 2
        assert texto in capsys.readouterr().err


@pytest.mark.parametrize("demo_", [True, False])
def test_sirve_y_para_ordenadamente(tmp_path: Path, capsys: Any, monkeypatch: Any, demo_: bool) -> None:
    vistos: list[Soc] = []
    original = Soc.arranca

    def arranca(self: Soc) -> None:
        vistos.append(self)
        original(self)

    monkeypatch.setattr(Soc, "arranca", arranca)
    monkeypatch.setattr("centinela.servidor._espera_fin", lambda: None)
    ruta = tmp_path / "soc.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/s.db"\n')
    assert sirve(ruta, "127.0.0.1:0", demo=demo_) == 0
    salida = capsys.readouterr().out
    assert "http://127.0.0.1:" in salida and ("lucia" in salida) is demo_
    assert not vistos[0].vigia.vivo()


def test_con_tls(tmp_path: Path) -> None:
    certificado(tmp_path, "s.pem", "s.key")
    m = monta(tmp_path, tls=_contexto(str(tmp_path / "s.pem"), str(tmp_path / "s.key")))
    try:
        n = Navegador(m.puerto, ssl.create_default_context(cafile=str(tmp_path / "s.pem")))
        cuerpo = json.dumps({"usuario": "admin", "clave": CLAVE}).encode()
        cab = {"X-Centinela": "1", "Content-Type": "application/json"}
        codigo, fuera, _ = n.crudo("POST", "/api/entrar", cuerpo, cab)
        assert codigo == 200 and fuera["Set-Cookie"].endswith("; Secure")
        with pytest.raises((OSError, http.client.HTTPException)):
            Navegador(m.puerto).get("/api/salud")
        assert n.crudo("GET", "/")[0] == 200
    finally:
        m.soc.para()


def carga_soc(carpeta: Path) -> Any:
    ruta = carpeta / "c.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{carpeta}/s.db"\n')
    return carga(ruta, {})


def test_comprobar_sigue_aunque_falle_uno(tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    ruta = tmp_path / "c.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/c.db"\n')
    ahora = 1_800_000_000 // 600 * 600
    monkeypatch.setattr(time, "time", lambda: ahora + 1.0)  # sin depender del reloj real
    filas = [{"tiempo": ahora - 600, "ip": "1", "metodo": "GET", "ruta": "/", "estado": 200}]
    (tmp_path / "bien.jsonl").write_text(json.dumps(filas[0]))
    bd = Almacen(tmp_path / "c.db")
    inv = Inventario(bd)
    for cliente, fichero in (("acme", "no-existe"), ("globex", "bien.jsonl")):
        inv.alta_cliente(cliente, cliente)
        inv.alta_conexion(cliente, "logs", "fichero", {"ruta": str(tmp_path / fichero)})
        inv.alta_servicio(cliente, "web", {"conexion": "logs", "waf": "aws", "retraso_minutos": 0})
    bd.cierra()
    assert main(["-c", str(ruta), "comprobar"]) == 1
    salida = capsys.readouterr().out
    assert "acme/web: MAL" in salida and "globex/web: 1 peticiones" in salida and "Todo listo" not in salida


def test_rechazar_exige_motivo(soc: Montaje) -> None:
    ana = soc.nav("ana")
    bd = soc.bd()
    pid = bd.crea_propuesta("acme/web", 600, "sin_regla", "f", None, DATOS, cliente="acme")
    for cuerpo in (
        {"accion": "rechazar"},
        {"accion": "rechazar", "motivo": ""},
        {"accion": "rechazar", "motivo": "  "},
    ):
        assert ana.post(f"/api/propuesta/{pid}/decide", cuerpo) == (422, {"error": "Escribe el motivo del rechazo."})
    assert bd.propuesta(pid)["estado"] == "pendiente"
    assert ana.post(f"/api/propuesta/{pid}/decide", {"accion": "rechazar", "motivo": "es un backup"})[0] == 200
    bd.cierra()


def test_los_errores_no_llevan_nombres_internos(soc: Montaje) -> None:
    admin = soc.nav("admin")
    base = "/api/clientes/acme"
    assert admin.post(f"{base}/conexiones", SPLUNK)[0] == 200
    servicio = {"id": "web", "waf": "akamai", "conexion": "siem", "fuente": {"consulta": "search index=waf"}}
    cf = {"id": "cf", "tipo": "cloudflare", "secreto": "token-cf-123"}
    assert admin.post(f"{base}/conexiones", cf)[0] == 200
    pruebas: list[tuple[str, dict[str, Any], str]] = [
        (f"{base}/conexiones", {**SPLUNK, "id": "a", "datos": {"url": "https://[x"}}, "La dirección de la conexión"),
        (f"{base}/conexiones", {**SPLUNK, "id": "a", "datos": {}}, "Escribe la dirección"),
        (f"{base}/conexiones", {**SPLUNK, "id": "a", "datos": {"url": "http://s.example"}}, "sin cifrar"),
        (f"{base}/conexiones", {**SPLUNK, "id": "a", "datos": {"url": "https://s.example", "espera": 0}}, "La espera"),
        (f"{base}/conexiones", {**SPLUNK, "id": "a", "datos": {"url_mala": "x"}}, "no se reconocen"),
        (f"{base}/conexiones", {**SPLUNK, "id": "a", "tipo": "ftp"}, "tipo de conexión"),
        (f"{base}/servicios", {**servicio, "ventana_minutos": 0}, "La ventana debe estar entre 1 y 1440 minutos."),
        (f"{base}/servicios", {**servicio, "ventana_minutos": 7}, "partes iguales"),
        (f"{base}/servicios", {**servicio, "dias_base": 99}, "días de histórico"),
        (f"{base}/servicios", {**servicio, "rutas_sensibles": ["mal"]}, "ruta sensible"),
        (f"{base}/servicios", {**servicio, "ajustes": {"min_senales": 9}}, "Un ajuste de la detección"),
        (f"{base}/servicios", {**servicio, "waf": "x"}, "Elige un WAF"),
        (f"{base}/servicios", {**servicio, "fuente": {}}, "Falta la consulta"),
        (f"{base}/servicios", {**servicio, "inventada_x": 1}, "no se reconocen"),
        (f"{base}/servicios", {"id": "web", "waf": "cloudflare", "conexion": "cf", "zona": ""}, "Falta elegir"),
        ("/api/clientes", {"id": "otro", "nombre": "x", "usar_llm": "no"}, "modelo de IA"),
        ("/api/clientes", {"id": "otro", "nombre": " "}, "nombre"),
        ("/api/usuarios", {"nombre": "b", "clave": CLAVE, "rol": "jefe"}, "El rol"),
    ]
    for ruta, cuerpo, texto in pruebas:
        codigo, r = admin.post(ruta, cuerpo)
        assert codigo == 422 and texto in r["error"], (cuerpo, r)
        assert not re.search(r"servicios\.|datos\.|avisos\.|[a-z]+_[a-z_]+", r["error"]), r["error"]
