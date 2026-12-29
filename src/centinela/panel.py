"""Asistente y panel web en el propio equipo.

Solo escucha en 127.0.0.1 y pide una clave de un solo arranque. Para usarlo en un servidor,
abre un túnel: ``ssh -L 8765:127.0.0.1:8765 servidor``.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any

from centinela import montaje
from centinela.almacen import CADUCADA, DIA, RECHAZADA
from centinela.avisos import NOMBRES
from centinela.cloudflare import API, Cloudflare
from centinela.config import Config, carga, interpreta, lee_secretos
from centinela.errores import CentinelaError
from centinela.llm import Modelo
from centinela.servicio import Centinela

log = logging.getLogger("centinela")


class Panel:
    def __init__(self, ruta: Path, *, demo: bool = False):
        self.ruta, self.demo = ruta, demo
        self.clave = secrets.token_urlsafe(24)
        self.cuenta: Any = None
        self.trabajo = {"fase": "sin configurar", "detalle": ""}
        self._despierta, self._para = threading.Event(), threading.Event()
        self._hilo: threading.Thread | None = None
        self._cerrojo = threading.Lock()
        if demo:
            from centinela.cuenta_demo import CuentaDemo

            self.cuenta = CuentaDemo()
        elif ruta.exists():
            self.arranca()

    # --- trabajo de fondo ----------------------------------------------------------

    def _config(self) -> tuple[Config, dict[str, str]]:
        entorno = lee_secretos(self.ruta)
        return carga(self.ruta, entorno), entorno

    def arranca(self) -> None:
        with self._cerrojo:
            if self._hilo:
                self._para.set()
                self._despierta.set()
                self._hilo.join(timeout=300)
            # cada trabajo tiene su señal de parada: si el anterior aún no ha salido, no puede revivir
            self._para = threading.Event()
            self._hilo = threading.Thread(target=self._bucle, args=(self._para,), daemon=True)
            self._hilo.start()

    def _bucle(self, para: threading.Event) -> None:
        c = None
        try:
            c = Centinela(*self._config())
            c.parar = para.is_set  # también a mitad de una carga larga
            for s in c.cfg.servicios.values():
                if para.is_set():
                    return
                self.trabajo = {"fase": "aprendiendo", "detalle": f"Cargando {s.dias_base} días de {s.nombre}"}
                # la última ventana cerrada se deja para analizarla, no para darla por normal
                c.carga_historico(s, s.dias_base, int(time.time()) - s.ventana_minutos * 60)
            while not para.is_set():
                self.trabajo = {"fase": "analizando", "detalle": "Revisando las ventanas nuevas"}
                fallos = c.ciclo()
                cuando = time.strftime("%H:%M")
                self.trabajo = (
                    {"fase": "con errores", "detalle": f"Última revisión a las {cuando}. Mira la consola."}
                    if fallos
                    else {"fase": "vigilando", "detalle": f"Última revisión a las {cuando}"}
                )
                self._despierta.wait(60)
                self._despierta.clear()
        except CentinelaError as e:
            self.trabajo = {"fase": "parado", "detalle": str(e)}
            log.error("%s", e)
        except Exception:
            self.trabajo = {"fase": "parado", "detalle": "Error inesperado. Mira la consola."}
            log.exception("el trabajo de fondo se ha parado")
        finally:
            if c:
                c.bd.cierra()

    # --- acciones ------------------------------------------------------------------

    def _eleccion(self, e: dict[str, Any]) -> dict[str, Any]:
        """En la demo, la cuenta es la simulada."""
        if self.demo:
            e = {
                **e,
                "url_cloudflare": self.cuenta.url,
                "secretos": {**(e.get("secretos") or {}), "CLOUDFLARE_TOKEN": "demo"},
            }
            if (e.get("siem") or {}).get("tipo") == "cloudflare":
                e["siem"] = {**e["siem"], "url": self.cuenta.url, "pausa": 0}
        return e

    def zonas(self, d: dict[str, Any]) -> Any:
        token = "demo" if self.demo else str(d.get("token", "")).strip()
        if not token:
            raise CentinelaError("pega el token de Cloudflare")
        api = Cloudflare(token, self.cuenta.url if self.demo else API)
        return [{"id": z.id, "nombre": z.nombre, "plan": z.plan} for z in api.zonas()]

    def modelos(self, d: dict[str, Any]) -> Any:
        if d.get("tipo") == "anthropic":
            m = Modelo({"tipo": "anthropic", "secreto_env": "K"}, {"K": str(d.get("clave", "")).strip()})
        else:
            m = Modelo({"tipo": "ollama", "url": d.get("url"), "permitir_http": bool(d.get("permitir_http"))}, {})
        return m.disponibles()

    def prueba(self, d: dict[str, Any]) -> Any:
        """Lee la última ventana cerrada del primer dominio, sin guardar nada."""
        cfg, sec = montaje.construye(self._eleccion({**d, "modelo": {}}), ":memory:")
        c = Centinela(interpreta(cfg), {**os.environ, **sec})
        try:
            s = next(iter(c.cfg.servicios.values()))
            paso = s.ventana_minutos * 60
            v = c.lee_ventana(s, (int(time.time()) - s.retraso_minutos * 60) // paso * paso - paso)
            return {"dominio": s.dominio, "peticiones": v.validos, "ilegibles": v.invalidos,
                    "sin_ja4": v.sin_ja4, "sin_asn": v.sin_asn, "minutos": s.ventana_minutos}  # fmt: skip
        finally:
            c.bd.cierra()

    def guarda(self, d: dict[str, Any]) -> Any:
        previos = lee_secretos(self.ruta) if self.ruta.exists() else {}
        cfg, sec = montaje.construye(self._eleccion(d), str(self.ruta.with_name("centinela.db").resolve()))
        for k in ("CLOUDFLARE_TOKEN", "SIEM_SECRETO", "ANTHROPIC_API_KEY"):
            if k not in sec and previos.get(k):
                sec[k] = previos[k]
        montaje.guarda(self.ruta, cfg, sec)
        self.trabajo = {"fase": "aprendiendo", "detalle": "Preparando el histórico"}
        self.arranca()
        return {}

    def decide(self, d: dict[str, Any]) -> Any:
        persona, motivo = str(d.get("persona", "")), str(d.get("motivo", ""))[:500]
        c = Centinela(*self._config())
        try:
            if d.get("accion") == "rechazar":
                c.bd.revisa(str(d["id"]), RECHAZADA, persona, motivo)
                c.retira_vencidas()
            elif d.get("accion") in ("aprobar", "aplicar"):
                c.aprueba(str(d["id"]), persona, motivo, aplicar=d["accion"] == "aplicar")
            else:
                raise CentinelaError("acción desconocida")
        finally:
            c.bd.cierra()
        return {}

    def revisa(self, d: dict[str, Any]) -> Any:
        self._despierta.set()
        return {}

    def estado(self) -> Any:
        fuera: dict[str, Any] = {
            "demo": self.demo, "configurado": self.ruta.exists(), "trabajo": self.trabajo, "senales": NOMBRES,
            "wafs": montaje.WAFS, "siems": montaje.SIEMS, "modelo_claude": montaje.MODELO_CLAUDE,
        }  # fmt: skip
        if not self.ruta.exists():
            return fuera
        cfg, entorno = self._config()
        c = Centinela(cfg, entorno)
        try:
            ahora = int(time.time())
            fuera["servicios"] = []
            for s in cfg.servicios.values():
                hechas = len(c.bd.procesadas(s.nombre, ahora - s.dias_base * DIA, ahora))
                fuera["servicios"].append({
                    "nombre": s.nombre, "dominio": s.dominio or s.nombre, "waf": montaje.WAFS[s.waf]["nombre"], "fuente": s.fuente["tipo"],
                    "historico": min(100, round(100 * hechas * s.ventana_minutos * 60 / (s.dias_base * DIA))),
                    "ultima": c.bd.ultima_ventana(s.nombre), "ventana": s.ventana_minutos,
                    "ventanas": c.bd.ultimas_decisiones(s.nombre, 48), "aplica": c.puede_aplicar(s.nombre),
                })  # fmt: skip
            fuera["modelo"] = _describe(cfg)
            fuera["propuestas"] = []
            for p in c.bd.propuestas()[:100]:
                s_p = cfg.servicios.get(p["servicio"])
                regla = c.compila(p) if p["servicio"] in cfg.servicios and p["estado"] != CADUCADA else None
                fuera["propuestas"].append({
                    **{k: p[k] for k in ("id", "servicio", "ventana", "veces", "decision", "datos", "estado", "caduca")},
                    "dominio": (s_p.dominio if s_p else "") or p["servicio"], "neutra": str(p["regla"]) if p["regla"] else "", "aplicada": bool(p["aplicada"]),
                    "regla": regla.cuerpo if regla else "", "accion": regla.accion if regla else "",
                    "avisos": regla.avisos if regla else [], "aplica": c.puede_aplicar(p["servicio"]),
                    "historial": c.bd.auditoria(p["id"]),
                })  # fmt: skip
        finally:
            c.bd.cierra()
        return fuera


def _describe(cfg: Config) -> str:
    if not cfg.llm:
        return "Sin modelo"
    texto = str(cfg.llm["modelo"])
    if cfg.llm.get("juez"):
        return f"{texto} discute, {cfg.llm['juez']['modelo']} decide"
    return texto + (", con debate" if cfg.llm.get("debate") else "")


def crea_servidor(panel: Panel, puerto: int) -> ThreadingHTTPServer:
    pagina = resources.files("centinela").joinpath("panel.html").read_text(encoding="utf-8")
    acciones = {
        "/api/zonas": panel.zonas, "/api/modelos": panel.modelos, "/api/prueba": panel.prueba,
        "/api/guarda": panel.guarda, "/api/decide": panel.decide, "/api/revisa": panel.revisa,
    }  # fmt: skip

    class H(BaseHTTPRequestHandler):
        server_version, sys_version = "Centinela", ""

        def _envia(
            self, codigo: int, cuerpo: str, tipo: str = "application/json", cab: dict[str, str] | None = None
        ) -> None:
            datos = cuerpo.encode()
            self.send_response(codigo)
            for k, v in {
                "Content-Type": f"{tipo}; charset=utf-8", "Content-Length": str(len(datos)), "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                **(cab or {}),
            }.items():  # fmt: skip
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(datos)

        def _local(self) -> bool:
            """Evita que otra web llegue al panel haciendo que su dominio apunte a 127.0.0.1."""
            p = self.connection.getsockname()[1]
            return self.headers.get("Host") in (f"127.0.0.1:{p}", f"localhost:{p}")

        def _dentro(self) -> bool:
            for trozo in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = trozo.strip().partition("=")
                if k == "centinela" and hmac.compare_digest(v.encode(), panel.clave.encode()):
                    return True
            return False

        def do_GET(self) -> None:
            if not self._local():
                return self._envia(403, "{}")
            ruta, _, consulta = self.path.partition("?")
            if ruta == "/" and hmac.compare_digest(consulta.encode(), f"clave={panel.clave}".encode()):
                galleta = f"centinela={panel.clave}; HttpOnly; SameSite=Strict; Path=/"
                return self._envia(303, "", cab={"Location": "/", "Set-Cookie": galleta})
            if not self._dentro():
                return self._envia(
                    403, "Abre la dirección completa que ha escrito Centinela en la consola.", "text/plain"
                )
            if ruta == "/api/estado":
                return self._hace(panel.estado)
            if ruta != "/":
                return self._envia(404, "{}")
            nonce = secrets.token_urlsafe(16)
            csp = (
                f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; connect-src 'self'; "
                "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            )
            return self._envia(200, pagina.replace("NONCE", nonce), "text/html", {"Content-Security-Policy": csp})

        def do_POST(self) -> None:
            # la cabecera propia obliga a una petición previa que otra web no puede superar
            if not self._local() or not self._dentro() or self.headers.get("X-Centinela") != "1":
                return self._envia(403, "{}")
            largo = int(self.headers.get("Content-Length") or 0)
            accion = acciones.get(self.path)
            if accion is None or largo > 200_000:
                return self._envia(404, "{}")
            try:
                cuerpo = json.loads(self.rfile.read(largo) or b"{}")
                if not isinstance(cuerpo, dict):
                    raise ValueError
            except ValueError:
                return self._envia(400, json.dumps({"error": "petición ilegible"}))
            return self._hace(lambda: accion(cuerpo))

        def _hace(self, f: Any) -> None:
            try:
                self._envia(200, json.dumps(f(), ensure_ascii=False))
            except CentinelaError as e:
                self._envia(422, json.dumps({"error": str(e)}, ensure_ascii=False))
            except (KeyError, TypeError, ValueError, AttributeError):
                log.exception("petición no válida al panel")
                self._envia(400, json.dumps({"error": "faltan datos o no son válidos"}))

        def log_message(self, *a: Any) -> None: ...

    return ThreadingHTTPServer(("127.0.0.1", puerto), H)


def sirve(ruta: Path, puerto: int, *, demo: bool = False, abrir: bool = True) -> int:
    with tempfile.TemporaryDirectory() as d:
        panel = Panel(Path(d) / "centinela.toml" if demo else ruta, demo=demo)
        try:
            servidor = crea_servidor(panel, puerto)
        except OSError as e:
            raise CentinelaError(f"no se puede abrir el puerto {puerto}: {e.strerror}. Prueba con --puerto") from e
        url = f"http://127.0.0.1:{servidor.server_address[1]}/?clave={panel.clave}"
        print(
            f"\nPanel de Centinela{' (demo, datos simulados)' if demo else ''}:\n\n  {url}\n\nCtrl+C para parar.\n",
            flush=True,
        )
        if abrir:
            webbrowser.open(url)
        try:
            servidor.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            panel._para.set()
            panel._despierta.set()
            servidor.server_close()
    return 0
