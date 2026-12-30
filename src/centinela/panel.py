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
from collections.abc import Callable
from importlib import resources
from pathlib import Path
from typing import Any

from centinela import consultas, montaje, web
from centinela.almacen import CADUCADA, DIA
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
            v = c.lee_ventana(s, s.corte(int(time.time())) - s.ventana_minutos * 60)
            return {"dominio": s.dominio, "peticiones": v.validos, "ilegibles": v.invalidos,
                    "sin_ja4": v.sin_ja4, "sin_asn": v.sin_asn, "minutos": s.ventana_minutos,
                    "campos_ausentes": c.campos_ausentes(s, v)}  # fmt: skip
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
            c.resuelve(str(d["id"]), str(d.get("accion")), persona, motivo)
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


class Manejador(web.Manejador):
    server: ServidorPanel
    protocol_version = "HTTP/1.0"  # una conexión por petición: el panel es de una persona

    def _rechaza_host(self) -> None:
        self._envia(403, "{}")

    def _dentro(self) -> bool:
        return hmac.compare_digest(self._galleta("centinela").encode(), self.server.panel.clave.encode())

    def despacha(self, metodo: str, camino: str, consulta: str, cuerpo: bytes) -> None:
        panel = self.server.panel
        if metodo != "GET":
            return self._cambia(camino, cuerpo)
        if camino == "/" and hmac.compare_digest(consulta.encode(), f"clave={panel.clave}".encode()):
            galleta = f"centinela={panel.clave}; HttpOnly; SameSite=Strict; Path=/"
            return self._envia(303, "", cab={"Location": "/", "Set-Cookie": galleta})
        if not self._dentro():
            return self._envia(403, "Abre la dirección completa que ha escrito Centinela en la consola.", "text/plain")
        if camino == "/api/estado":
            return self._hace(panel.estado)
        if camino == "/api/plantillas":
            return self._hace(consultas.plantillas)
        if camino != "/":
            return self._envia(404, "{}")
        self._envia_pagina(self.server.pagina)

    def _cambia(self, camino: str, cuerpo: bytes) -> None:
        # la cabecera propia obliga a una petición previa que otra web no puede superar
        if self.command != "POST" or not self._dentro() or self.headers.get("X-Centinela") != "1":
            return self._envia(403, "{}")
        accion = self.server.acciones.get(camino)
        if accion is None:
            return self._envia(404, "{}")
        datos = web.lee_json(cuerpo or b"{}")
        if datos is None:
            return self._envia(400, json.dumps({"error": "petición ilegible"}))
        self._hace(lambda: accion(datos))

    def _hace(self, f: Callable[[], Any]) -> None:
        try:
            self._envia(200, json.dumps(f(), ensure_ascii=False))
        except CentinelaError as e:
            self._error(422, str(e))
        except (KeyError, TypeError, ValueError, AttributeError):
            log.exception("petición no válida al panel")
            self._error(400, "faltan datos o no son válidos")


class ServidorPanel(web.Servidor):
    def __init__(self, panel: Panel, puerto: int):
        super().__init__(("127.0.0.1", puerto), Manejador)
        self.panel = panel
        self.permitidos = frozenset(f"{n}:{self.server_address[1]}" for n in ("127.0.0.1", "localhost"))
        self.pagina = resources.files("centinela").joinpath("panel.html").read_text(encoding="utf-8")
        self.acciones: dict[str, Callable[[dict[str, Any]], Any]] = {
            "/api/zonas": panel.zonas, "/api/modelos": panel.modelos, "/api/prueba": panel.prueba,
            "/api/guarda": panel.guarda, "/api/decide": panel.decide, "/api/revisa": panel.revisa,
        }  # fmt: skip


def crea_servidor(panel: Panel, puerto: int) -> ServidorPanel:
    return ServidorPanel(panel, puerto)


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
