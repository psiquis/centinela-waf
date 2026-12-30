"""Avisos por consola, Teams, Slack o webhook firmado."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Mapping
from typing import Any, Protocol
from urllib.parse import urlsplit

from centinela.compiladores import ReglaCompilada
from centinela.errores import ConfigError
from centinela.http import Cliente, Red, comprueba_destino, valida_url

NOMBRES = {
    "errores": "muchos errores 4xx",
    "muchas_rutas": "casi una ruta distinta por petición",
    "sondeo": "sondeo de rutas que no existen",
    "puerta_sensible": "insistencia sobre una ruta sensible",
    "sin_estaticos": "clientes que no cargan estáticos",
}


def _pct(x: float, dec: int = 1) -> str:
    return f"{100 * x:.{dec}f}".replace(".", ",") + " %"


def redacta(p: Mapping[str, Any], regla: ReglaCompilada | None) -> tuple[str, list[str], str]:
    """Título, líneas de texto y regla para copiar. No depende del LLM."""
    d = p["datos"]
    if p["estado"] == "caducada":
        return (
            f"[{p['servicio']}] Regla {p['id']} caducada",
            [f"Ha vencido el plazo de {p['regla']}.", "Retírala del WAF si no se retira sola."],
            "",
        )
    if p["decision"] == "ventana_no_analizada":
        titulo = f"[{p['servicio']}] Ventana no analizada: posible ataque volumétrico ({p['id']})"
        return titulo, [f"{d['motivo']}."], ""
    lineas = [
        f"No se ha usado {c} para decidir: el histórico se agrupó con otra configuración. Recárgalo."
        for c in d.get("ignorados", ())
    ] + [
        f"{s['campo']} {s['valor']}: del {_pct(s['antes'], 2)} al {_pct(s['ahora'])} del tráfico"
        for s in d["saltos"][:5]
    ]
    activas = [NOMBRES[k] for k, v in d["senales"].items() if v]
    if activas:
        lineas.append("Comportamiento: " + ", ".join(activas) + ".")
    if p["decision"] == "alerta_volumen":
        titulo = f"[{p['servicio']}] Volumen fuera de lo normal ({p['id']})"
        return titulo, [f"{d['motivo'][0].upper()}{d['motivo'][1:]}.", "Centinela no propone regla por volumen."], ""
    if v := d.get("volumen"):
        donde = f" en {v['ruta']}" if v["ruta"] else ""
        que = "fallos" if v["tipo"] == "errores" else "peticiones"
        lineas.append(f"Volumen{donde}: {v['ahora']} {que} frente a {v['mediana']} de costumbre a esta hora.")
    for actor in d.get("actores", ()):
        lineas.append(f"Actor conocido presente: {actor['nota']} ({actor['peticiones']} peticiones).")
    m = d["medidas"]
    if m.get("mitigadas"):
        lineas.append(f"El WAF ya había parado {m['mitigadas']} peticiones, que no se han contado.")
    if "peticiones" in m:
        quienes = f" de {m['clientes']} clientes" if m.get("clientes") else ""
        lineas.append(f"{m['peticiones']} peticiones{quienes}, {_pct(m['pct_4xx'] / 100)} con error 4xx.")
    if d.get("explicacion"):
        lineas += [f"{quien}: {que}" for quien, que in d.get("debate") or ()]
        lineas.append(f"Según el modelo ({d['veredicto']}): {d['explicacion']}")
    if regla:
        lineas.append(
            f"Regla propuesta: {p['regla']}. Cubre el {_pct(d['cobertura'], 0)} del exceso y habría tocado como mucho "
            f"el {_pct(d['colateral_sup'], 3)} del histórico."
        )
        lineas += regla.avisos
        if conjunto := d.get("conjunto"):
            lineas.append(
                f"Es una de {conjunto['reglas']} reglas para el mismo ataque: ninguna llega sola, juntas cubren el "
                f"{_pct(conjunto['cobertura'], 0)}."
            )
        lineas.append(f"Para decidir: centinela aprobar {p['id']} o centinela rechazar {p['id']}")
        que = "Recordatorio, sigue pendiente" if p.get("recordatorios") else "Posible ataque, con regla propuesta"
        return f"[{p['servicio']}] {que} ({p['id']})", lineas, regla.cuerpo
    lineas.append(f"Sin regla: {d['motivo']}.")
    que = "Recordatorio, sigue pendiente" if p.get("recordatorios") else "Posible ataque, sin regla segura"
    return f"[{p['servicio']}] {que} ({p['id']})", lineas, ""


def _sin_rutas(datos: Mapping[str, Any]) -> dict[str, Any]:
    """Las rutas de muestra se quedan en Centinela: no salen por un canal de avisos."""
    contexto = {k: v for k, v in (datos.get("contexto") or {}).items() if k != "rutas_muestra"}
    return {**datos, **({"contexto": contexto} if contexto else {})}


class Canal(Protocol):
    def envia(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> None: ...


class Consola:
    def envia(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> None:
        titulo, lineas, codigo = redacta(p, regla)
        print("\n".join(["", titulo, "=" * len(titulo), *lineas, *(["", codigo] if codigo else [])]), flush=True)


class Remoto:
    def __init__(self, cfg: Mapping[str, Any], entorno: Mapping[str, str], red: Red | None = None):
        self.tipo = cfg["tipo"]
        url = entorno.get(str(cfg.get("url_env", "")), "")
        if not url:
            texto = f"al aviso de tipo {self.tipo} le falta url_env o esa variable de entorno está vacía"
            raise ConfigError(texto, claro=f"Falta la dirección del canal de {self.tipo}.")
        self.clave = b""
        if cfg.get("firma_env"):
            self.clave = entorno.get(str(cfg["firma_env"]), "").encode()
            if not self.clave:
                claro = "Falta la clave con la que se firman los avisos."
                raise ConfigError(f"falta la variable de entorno {cfg['firma_env']}", claro=claro)
        valida_url(url, bool(cfg.get("permitir_http")), consulta=True)
        comprueba_destino(url, red)
        p = urlsplit(url)
        self.ruta = (p.path or "/") + (f"?{p.query}" if p.query else "")
        # plazo corto y un solo intento: los reintentos son cosa de la pasada siguiente
        self.http = Cliente(
            f"{p.scheme}://{p.netloc}", ca=cfg.get("ca"), permitir_http=bool(cfg.get("permitir_http")), espera=10,
            intentos=1, red=red, nombre=f"el canal de {self.tipo}",
        )  # fmt: skip

    def _cuerpo(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> dict[str, Any]:
        titulo, lineas, codigo = redacta(p, regla)
        if self.tipo == "slack":
            bloques: list[dict[str, Any]] = [
                {"type": "header", "text": {"type": "plain_text", "text": titulo[:150]}},
                {"type": "section", "text": {"type": "plain_text", "text": "\n".join(lineas)[:3000]}},
            ]
            if codigo:
                bloques.append({"type": "section", "text": {"type": "mrkdwn", "text": f"```{codigo[:2900]}```"}})
            return {"text": titulo, "blocks": bloques}
        if self.tipo == "teams":
            cuerpo: list[dict[str, Any]] = [
                {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": titulo},
                *({"type": "TextBlock", "wrap": True, "text": x} for x in lineas),
            ]
            if codigo:
                cuerpo.append({"type": "TextBlock", "wrap": True, "fontType": "Monospace",
                               "text": codigo.replace("\n", "\n\n")})  # fmt: skip
            tarjeta = {
                "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "version": "1.4", "body": cuerpo,
            }  # fmt: skip
            return {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": tarjeta}]}  # fmt: skip
        return {
            "id": p["id"], "servicio": p["servicio"], "estado": p["estado"], "decision": p["decision"],
            "ventana": p["ventana"], "titulo": titulo, "detalle": lineas,
            "regla_neutra": p["regla"].dic() if p["regla"] else None,
            "waf": regla.waf if regla else None, "accion": regla.accion if regla else None, "regla": codigo or None,
            "datos": _sin_rutas(p["datos"]),
        }  # fmt: skip

    def envia(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> None:
        self.publica(self._cuerpo(p, regla))

    def publica(self, cuerpo: dict[str, Any]) -> None:
        """Envía un objeto JSON, firmado si el canal tiene clave."""
        cab = {}
        if self.clave:
            marca = str(int(time.time()))
            mensaje = marca.encode() + b"." + json.dumps(cuerpo, ensure_ascii=False).encode()
            cab = {
                "X-Centinela-Fecha": marca,
                "X-Centinela-Firma": "sha256=" + hmac.new(self.clave, mensaje, hashlib.sha256).hexdigest(),
            }
        self.http.envia(self.ruta, cuerpo, cab)


def crea_canales(cfgs: list[dict[str, Any]], entorno: Mapping[str, str], red: Red | None = None) -> list[Canal]:
    canales: list[Canal] = []
    for c in cfgs or [{"tipo": "consola"}]:
        if c.get("tipo") == "consola":
            canales.append(Consola())
        elif c.get("tipo") in ("teams", "slack", "webhook"):
            canales.append(Remoto(c, entorno, red))
        else:
            raise ConfigError(f"aviso desconocido: {c.get('tipo')}. Opciones: consola, teams, slack, webhook")
    return canales
