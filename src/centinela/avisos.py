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
from centinela.http import Cliente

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
    lineas = [
        f"{s['campo']} {s['valor']}: del {_pct(s['antes'], 2)} al {_pct(s['ahora'])} del tráfico"
        for s in d["saltos"][:5]
    ]
    activas = [NOMBRES[k] for k, v in d["senales"].items() if v]
    if activas:
        lineas.append("Comportamiento: " + ", ".join(activas) + ".")
    if d["medidas"]:
        m = d["medidas"]
        lineas.append(
            f"{m['peticiones']} peticiones de {m['clientes']} clientes, {_pct(m['pct_4xx'] / 100)} con error 4xx."
        )
    if d.get("explicacion"):
        lineas += [f"{quien}: {que}" for quien, que in d.get("debate") or ()]
        lineas.append(f"Según el modelo ({d['veredicto']}): {d['explicacion']}")
    if regla:
        lineas.append(
            f"Regla propuesta: {p['regla']}. Cubre el {_pct(d['cobertura'], 0)} del exceso y habría tocado como mucho "
            f"el {_pct(d['colateral_sup'], 3)} del histórico."
        )
        lineas += regla.avisos
        lineas.append(f"Para decidir: centinela aprobar {p['id']} o centinela rechazar {p['id']}")
        return f"[{p['servicio']}] Posible ataque, con regla propuesta ({p['id']})", lineas, regla.cuerpo
    lineas.append(f"Sin regla: {d['motivo']}.")
    return f"[{p['servicio']}] Posible ataque, sin regla segura ({p['id']})", lineas, ""


class Canal(Protocol):
    def envia(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> None: ...


class Consola:
    def envia(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> None:
        titulo, lineas, codigo = redacta(p, regla)
        print("\n".join(["", titulo, "=" * len(titulo), *lineas, *(["", codigo] if codigo else [])]), flush=True)


class Remoto:
    def __init__(self, cfg: Mapping[str, Any], entorno: Mapping[str, str]):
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
        p = urlsplit(url)
        self.ruta = (p.path or "/") + (f"?{p.query}" if p.query else "")
        self.http = Cliente(
            f"{p.scheme}://{p.netloc}", ca=cfg.get("ca"), permitir_http=bool(cfg.get("permitir_http")), espera=20
        )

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
            "datos": p["datos"],
        }  # fmt: skip

    def envia(self, p: Mapping[str, Any], regla: ReglaCompilada | None) -> None:
        cuerpo, cab = self._cuerpo(p, regla), {}
        if self.clave:
            marca = str(int(time.time()))
            mensaje = marca.encode() + b"." + json.dumps(cuerpo, ensure_ascii=False).encode()
            cab = {
                "X-Centinela-Fecha": marca,
                "X-Centinela-Firma": "sha256=" + hmac.new(self.clave, mensaje, hashlib.sha256).hexdigest(),
            }
        self.http.envia(self.ruta, cuerpo, cab)


def crea_canales(cfgs: list[dict[str, Any]], entorno: Mapping[str, str]) -> list[Canal]:
    canales: list[Canal] = []
    for c in cfgs or [{"tipo": "consola"}]:
        if c.get("tipo") == "consola":
            canales.append(Consola())
        elif c.get("tipo") in ("teams", "slack", "webhook"):
            canales.append(Remoto(c, entorno))
        else:
            raise ConfigError(f"aviso desconocido: {c.get('tipo')}. Opciones: consola, teams, slack, webhook")
    return canales
