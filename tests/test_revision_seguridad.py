"""Configuración, direcciones salientes, sesiones, límites y servidor."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from centinela import servidor as modulo_servidor
from centinela.acceso import Acceso
from centinela.almacen import Almacen
from centinela.api import Intentos, Rechazo
from centinela.compiladores import accion_de, valida_opciones
from centinela.config import interpreta
from centinela.errores import CentinelaError, ConfigError, ServicioExternoError
from centinela.http import Cliente, Red, comprueba_destino, valida_url
from centinela.modelo import Regla
from tests.test_servidor import CLAVE, monta

T = 1_800_000_000


# --- punto 1 y 4: opciones del WAF ------------------------------------------------


@pytest.mark.parametrize(("waf", "opciones"), [
    ("aws", {"prioridad": "1"}), ("aws", {"prioridad": -1}), ("cloudflare", {"accion": "skip"}),
    ("cloudflare", {"otra": 1}), ("akamai", {"listas_asn": {"x": "y"}}), ("f5_xc", {"accion": "ALLOW"}),
])  # fmt: skip
def test_opciones_del_waf_cerradas(waf: str, opciones: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        valida_opciones(waf, opciones)


def test_de_fabrica_la_accion_de_menor_impacto() -> None:
    assert accion_de("cloudflare", {}) == "log" and accion_de("f5_xc", {}) == "NEXT_POLICY"


def servicio(**mas: Any) -> dict[str, Any]:
    web = {"waf": "cloudflare", "fuente": {"tipo": "fichero", "ruta": "x"}, **mas}
    return {"servicios": {"web": web}}


def test_bloquear_exige_permiso_explicito() -> None:
    with pytest.raises(ConfigError, match="permite_bloqueo"):
        interpreta(servicio(opciones_waf={"accion": "block"}))
    s = interpreta(servicio(opciones_waf={"accion": "block"}, permite_bloqueo=True)).servicios["web"]
    assert s.permite_bloqueo and not s.permite_aplicar


# --- punto 8: direcciones salientes -----------------------------------------------


@pytest.mark.parametrize("url", ["https://a.example/x#y", "https://a.example/x?y=1", "https://u:p@a.example/"])
def test_direcciones_con_consulta_o_fragmento_no_valen(url: str) -> None:
    with pytest.raises((ConfigError, ValueError)):
        valida_url(url, False)


def test_los_canales_si_llevan_consulta() -> None:
    valida_url("https://a.example/hook?sig=abc", False, consulta=True)


@pytest.mark.parametrize("url", [
    "https://169.254.169.254/x", "https://[fe80::1]/", "https://127.0.0.1/", "https://10.1.2.3/",
    "https://[::1]/", "https://[::ffff:169.254.169.254]/", "https://localhost/",
])  # fmt: skip
def test_destinos_internos_cerrados(url: str) -> None:
    with pytest.raises(ServicioExternoError):
        comprueba_destino(url, Red())


def test_la_lista_abre_lo_privado_pero_nunca_los_metadatos() -> None:
    red = Red(("10.0.0.0/8", "169.254.0.0/16"))
    comprueba_destino("https://10.1.2.3/", red)
    with pytest.raises(ServicioExternoError):
        comprueba_destino("https://169.254.169.254/", red)


def test_el_texto_del_error_ajeno_no_vuelve_y_no_parte_el_registro(servidor: Any, caplog: Any) -> None:
    servidor.responde = lambda _: (403, {"error": "interno\nERROR falso"})
    with pytest.raises(ServicioExternoError) as e:
        Cliente(servidor.url, permitir_http=True, rechazo="Revisa el token.").json("GET", "/x")
    assert "403" in e.value.claro and "Revisa el token." in e.value.claro
    assert "interno" not in e.value.claro and "interno" not in str(e.value)
    assert not any("\n" in r.getMessage() for r in caplog.records)


def test_respuesta_enorme_se_corta(servidor: Any, monkeypatch: Any) -> None:
    from centinela import http as modulo

    monkeypatch.setattr(modulo, "MAX_RESPUESTA", 1_000)
    servidor.responde = lambda _: (200, {"x": "a" * 5_000})
    with pytest.raises(ServicioExternoError):
        Cliente(servidor.url, permitir_http=True).json("GET", "/x")


# --- punto 7 y 10, C19: entrar ----------------------------------------------------


@pytest.fixture
def acceso(tmp_path: Path) -> Any:
    bd = Almacen(tmp_path / "a.db")
    a = Acceso(bd)
    a.alta_usuario("ana", CLAVE, "admin")
    yield a
    bd.cierra()


def test_los_fallos_sueltos_caducan(acceso: Acceso) -> None:
    for i in range(8):
        assert acceso.entra("ana", "mala mala mala", T + i * 1_000) is None
    assert acceso.entra("ana", CLAVE, T + 9_000)


def test_la_clave_nueva_tiene_que_ser_otra(acceso: Acceso) -> None:
    token = acceso.entra("ana", CLAVE, T)
    assert token
    with pytest.raises(CentinelaError, match="distinta"):
        acceso.cambia_clave_propia("ana", CLAVE, CLAVE, token, T)


def test_la_clave_de_menor_coste_se_vuelve_a_cifrar(acceso: Acceso) -> None:
    import hashlib

    sal = b"s" * 16
    vieja = hashlib.scrypt(CLAVE.encode(), salt=sal, n=2**15, r=8, p=1, maxmem=2**26)
    acceso.bd.bd.execute("UPDATE usuarios SET clave=?", (f"scrypt$32768$8$1${sal.hex()}${vieja.hex()}",))
    assert acceso.entra("ana", CLAVE, T)
    assert acceso.bd.bd.execute("SELECT clave FROM usuarios").fetchone()[0].startswith("scrypt$131072$")
    assert acceso.entra("ana", CLAVE, T)


def test_la_sesion_sin_uso_se_cierra(acceso: Acceso) -> None:
    a, b = (acceso.entra("ana", CLAVE, T) or "" for _ in range(2))
    for minuto in range(10, 130, 10):
        assert acceso.sesion(a, T + minuto * 60, inactividad=60)
        # lo que la página pide sola no cuenta como uso
        acceso.sesion(b, T + minuto * 60, inactividad=60, actividad=False)
    assert acceso.sesion(b, T + 121 * 60, inactividad=60) is None
    assert acceso.sesion(a, T + 12 * 3_600, inactividad=60) is None  # el tope absoluto sigue


def test_el_limite_no_rechaza_a_quien_acierta(monkeypatch: Any) -> None:
    intentos = Intentos()
    for i in range(40):  # muchos fallos de una dirección con usuarios distintos
        with intentos.turno("1.1.1.1", f"u{i}") as fallo:
            fallo()
    with intentos.turno("1.1.1.1", "ana"):
        pass
    for _ in range(10):
        with intentos.turno("1.1.1.1", "eva") as fallo:
            fallo()
    with pytest.raises(Rechazo), intentos.turno("1.1.1.1", "eva"):
        pass


# --- el servidor: punto 2, 9, C14, C15, C26 ---------------------------------------


@pytest.fixture
def soc(tmp_path: Path) -> Any:
    m = monta(tmp_path)
    yield m
    m.soc.para()


def test_salud_503_sin_vigia(soc: Any) -> None:
    codigo, r = soc.nav().get("/api/salud")
    assert codigo == 503 and r["vigia"] is False and r["ok"] is False


def test_la_conexion_se_reutiliza(soc: Any) -> None:
    c = http.client.HTTPConnection("127.0.0.1", soc.puerto, timeout=10)
    for _ in range(3):
        c.request("GET", "/")
        r = c.getresponse()
        assert r.version == 11 and r.read() and r.getheader("Connection") != "close"
    c.close()


def test_una_peticion_a_cuentagotas_se_corta(soc: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr(modulo_servidor, "PLAZO_PETICION", 1)
    with socket.create_connection(("127.0.0.1", soc.puerto), timeout=10) as s:
        s.sendall(b"GET / HTTP/1.1\r\n")
        inicio = time.monotonic()
        try:
            for _ in range(40):  # cada trozo llega a tiempo, el conjunto no
                time.sleep(0.2)
                s.sendall(b"X-A: 1\r\n")
        except OSError:
            pass
        assert time.monotonic() - inicio < 6


def test_paginas_de_cola_y_auditoria(soc: Any) -> None:
    bd = soc.bd()
    for i in range(5):
        pid = bd.crea_propuesta("acme/web", i * 600, "alerta_sin_regla", str(i), None, {}, cliente="acme")
        bd.anota(pid, "ana", "asignada", "")
    bd.cierra()
    admin = soc.nav("admin")
    r = admin.get("/api/cola?por_pagina=2&pagina=3")[1]
    assert (r["total"], len(r["propuestas"]), r["pagina"]) == (5, 1, 3)
    r = admin.get("/api/auditoria?por_pagina=2")[1]
    assert r["total_decisiones"] == 5 and len(r["decisiones"]) == 2
    assert admin.get("/api/cola?por_pagina=0")[0] == 400 and admin.get("/api/cola?por_pagina=9999")[0] == 400


def test_tope_de_notas(soc: Any) -> None:
    bd = soc.bd()
    pid = bd.crea_propuesta("acme/web", 0, "alerta_sin_regla", "f", None, {}, cliente="acme")
    for _ in range(200):
        bd.anade_nota(pid, "ana", "x")
    bd.cierra()
    codigo, r = soc.nav("ana").post(f"/api/propuesta/{pid}/nota", {"texto": "una más"})
    assert codigo == 422 and "máximo" in r["error"]


def test_si_falla_la_confirmacion_el_secreto_vuelve_atras(soc: Any, monkeypatch: Any) -> None:
    admin = soc.nav("admin")
    con = {"id": "s", "tipo": "splunk", "datos": {"url": "https://siem.example"}, "secreto": "secreto-viejo"}
    assert admin.post("/api/clientes/acme/conexiones", con)[0] == 200
    fichero = soc.soc.api.cfg_viva.secretos
    antes = fichero.read_bytes()
    original = Almacen.transaccion

    class Fallo(Exception):
        pass

    from contextlib import contextmanager

    @contextmanager
    def rompe(self: Almacen) -> Any:
        fuera = not self.bd.in_transaction
        with original(self):
            yield
            if fuera:
                raise Fallo

    monkeypatch.setattr(Almacen, "transaccion", rompe)
    assert admin.post("/api/clientes/acme/conexiones/s", {"secreto": "secreto-nuevo"})[0] == 500
    assert fichero.read_bytes() == antes


def test_no_se_guarda_una_conexion_a_los_metadatos(soc: Any) -> None:
    con = {"id": "s", "tipo": "splunk", "datos": {"url": "https://169.254.169.254"}, "secreto": "x" * 8}
    codigo, r = soc.nav("admin").post("/api/clientes/acme/conexiones", con)
    assert codigo in (422, 502) and "No se permite" in r["error"]


def test_parada_ordenada_con_sigterm(tmp_path: Path) -> None:
    ruta = tmp_path / "c.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/s.db"\n')
    registro = tmp_path / "salida"
    with registro.open("w") as salida:
        p = subprocess.Popen(
            [sys.executable, "-u", "-m", "centinela", "-c", str(ruta), "servidor", "--escucha", "127.0.0.1:0"],
            stdout=salida, stderr=subprocess.STDOUT,
        )  # fmt: skip
    try:
        limite = time.monotonic() + 30
        while not (puerto := re.search(r"http://127\.0\.0\.1:(\d+)/", registro.read_text())):
            assert p.poll() is None and time.monotonic() < limite, registro.read_text()
            time.sleep(0.1)
        c = http.client.HTTPConnection("127.0.0.1", int(puerto[1]), timeout=10)
        c.request("GET", "/api/salud")
        assert json.loads(c.getresponse().read())["vigia"] is True
        p.send_signal(signal.SIGTERM)  # con una conexión abierta esperando otra petición
        assert p.wait(20) == 0
        assert "parada ordenada" in registro.read_text()
        c.close()
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


# --- C16: muchas reglas -----------------------------------------------------------


def test_la_linea_base_aguanta_miles_de_reglas(tmp_path: Path) -> None:
    bd = Almacen(tmp_path / "m.db")
    with bd.transaccion():
        for i in range(2_000):
            regla = Regla.de({"asn": i + 1, "ua": "curl/", "ruta": f"/r{i}"})
            bd.crea_propuesta("web", 0, "alerta_con_regla", str(i), regla, {})
        bd.bd.execute("INSERT INTO ventanas (servicio,inicio,total,decision) VALUES ('web',600,3,'x')")
        for asn, ruta in ((1, "/r0"), (1, "/otra"), (99_999, "/r0")):
            bd.bd.execute("INSERT INTO trafico VALUES ('web',600,'',?,'|curl/|','GET',?,1,0,0,0)", (asn, ruta))
    base = bd.linea_base("web", 1_200, 7)
    assert base.total == 2
    bd.cierra()


# --- C28: las páginas, sin navegador ----------------------------------------------


@pytest.mark.parametrize("pagina", ["soc.html", "panel.html"])
def test_el_javascript_de_las_paginas_se_puede_leer(tmp_path: Path, pagina: str) -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("no hay node")
    html = resources.files("centinela").joinpath(pagina).read_text(encoding="utf-8")
    trozos = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S)
    assert trozos
    for i, js in enumerate(trozos):
        fichero = tmp_path / f"{i}.js"
        fichero.write_text(js, encoding="utf-8")
        r = subprocess.run([node, "--check", str(fichero)], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
