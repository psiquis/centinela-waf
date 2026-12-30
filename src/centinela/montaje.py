"""Convierte lo que se elige en el asistente en una configuración completa."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from centinela import consultas
from centinela.aplicadores import APLICADORES
from centinela.compiladores import CONDICIONES, REGISTRO
from centinela.config import Config, interpreta
from centinela.consultas import DOMINIO
from centinela.errores import ConfigError
from centinela.fuentes import TIPOS_FUENTE

MODELO_CLAUDE = "claude-opus-5-6"

WAFS: dict[str, dict[str, Any]] = {
    k: {"nombre": w.nombre, "directo": k in APLICADORES, "donde": w.donde, "plantilla": w.plantilla}
    | ({"permisos": [*a.permisos], "escritura": a.escritura} if (a := APLICADORES.get(k)) else {})
    for k, w in REGISTRO.items()
}
SIEMS = {
    k: {"nombre": t.nombre, "resumen": t.resumen, "donde": t.donde} for k, t in TIPOS_FUENTE.items() if k != "fichero"
}


def consulta(tipo: str, siem: Mapping[str, Any], dominio: str) -> dict[str, Any]:
    """Consulta de partida para el asistente. Se puede editar en el fichero."""
    return consultas.consulta(
        tipo, str(siem.get("plantilla") or "cloudflare"), str(siem.get("indice", "")), dominio,
        campo_dominio=str(siem.get("campo_dominio") or ""), campo_tiempo=str(siem.get("campo_tiempo") or ""),
    )  # fmt: skip


def _fuente(e: Mapping[str, Any], dominio: str) -> dict[str, Any]:
    siem = e.get("siem") or {}
    tipo = siem.get("tipo")
    if tipo not in SIEMS:
        raise ConfigError("elige de dónde salen los logs")
    if tipo == "cloudflare":
        if e.get("waf") != "cloudflare":
            raise ConfigError("las analíticas de Cloudflare solo sirven si el WAF es Cloudflare")
        url = {k: siem[k] for k in ("url", "pausa") if k in siem}  # solo los rellena la demo
        return {"tipo": "cloudflare", "secreto_env": "CLOUDFLARE_TOKEN", **url}
    f = {"tipo": tipo, "url": str(siem.get("url", "")), "secreto_env": "SIEM_SECRETO", **consulta(tipo, siem, dominio)}
    if tipo == "opensearch" and siem.get("usuario"):
        f["usuario"] = str(siem["usuario"])
    if tipo == "xsiam":
        f |= {"clave_id": str(siem.get("clave_id", "")), "tipo_clave": siem.get("tipo_clave") or "avanzada"}
    if siem.get("ca"):
        f["ca"] = str(siem["ca"])
    return f


def _llm(m: Mapping[str, Any]) -> dict[str, Any] | None:
    modo = m.get("modo", "ninguno")
    local: dict[str, Any] = {
        "tipo": "ollama",
        "modelo": str(m.get("local", "")),
        "url": str(m.get("url") or "http://127.0.0.1:11434"),
    }
    if m.get("permitir_http"):
        local["permitir_http"] = True
    claude = {"tipo": "anthropic", "modelo": str(m.get("claude") or MODELO_CLAUDE), "secreto_env": "ANTHROPIC_API_KEY"}
    debate = {"debate": bool(m.get("debate"))}
    if modo == "ninguno":
        return None
    if modo in ("local", "mixto") and not local["modelo"]:
        raise ConfigError("elige el modelo local")
    if modo == "local":
        return local | debate
    if modo == "claude":
        return claude | debate
    if modo == "mixto":
        return local | {"debate": True, "juez": claude}
    raise ConfigError("elige un modelo")


def construye(e: Mapping[str, Any], base_datos: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Devuelve la configuración y los secretos, por separado. Falla si algo no cuadra."""
    waf = e.get("waf")
    if waf not in WAFS:
        raise ConfigError("elige un WAF")
    dominios = e.get("dominios") or []
    if not dominios:
        raise ConfigError("elige al menos un dominio")
    servicios: dict[str, Any] = {}
    for d in dominios:
        nombre = str(d.get("nombre", "")).strip().lower()
        if not DOMINIO.fullmatch(nombre):
            raise ConfigError(f"dominio no válido: {nombre[:60]}")
        s: dict[str, Any] = {
            "dominio": nombre, "waf": waf, "rutas": e.get("rutas") or [], "rutas_sensibles": e.get("sensibles") or [],
            "ventana_minutos": int(e.get("ventana") or 10), "fuente": _fuente(e, nombre),
        }  # fmt: skip
        if waf == "cloudflare":
            enterprise = d.get("plan") == "enterprise"
            s["zona"] = str(d.get("id", ""))
            # JA4 y la acción log solo existen en Enterprise
            s["condiciones"] = [c for c in CONDICIONES[waf] if c != "ja4" or enterprise]
            s["opciones_waf"] = {"accion": "log" if enterprise else "managed_challenge"}
            # marcar «aplicar» en el asistente es el permiso explícito; sin log, la regla la notan los visitantes
            s["permite_aplicar"] = bool(e.get("aplicar"))
            s["permite_afectar_visitantes"] = bool(e.get("aplicar")) and not enterprise
            s["doble_aprobacion"] = False  # el panel local es de una persona y no identifica usuarios
        servicios[nombre.replace(".", "-")[:40].strip("-")] = s
    if len(servicios) != len(dominios):
        raise ConfigError("hay dominios repetidos")
    cfg: dict[str, Any] = {"base_datos": base_datos, "servicios": servicios}
    if waf == "cloudflare":
        cf = {"secreto_env": "CLOUDFLARE_TOKEN", "permitir_aplicar": bool(e.get("aplicar"))}
        cfg["cloudflare"] = cf | ({"url": e["url_cloudflare"]} if e.get("url_cloudflare") else {})
    llm = _llm(e.get("modelo") or {})
    if llm:
        cfg["llm"] = llm
    dados = e.get("secretos") or {}
    secretos = {
        k: str(dados[k]).strip() for k in ("CLOUDFLARE_TOKEN", "SIEM_SECRETO", "ANTHROPIC_API_KEY") if dados.get(k)
    }
    if any("\n" in v for v in secretos.values()):
        raise ConfigError("una clave no puede tener saltos de línea")
    interpreta(cfg)
    return cfg, secretos


def a_toml(cfg: Mapping[str, Any]) -> str:
    """TOML legible. Solo cubre los tipos que usa la configuración."""

    def valor(v: Any) -> str:
        if isinstance(v, Mapping):
            return "{ " + ", ".join(f"{json.dumps(k)} = {valor(x)}" for k, x in v.items()) + " }"
        if isinstance(v, (list, tuple)):
            return "[" + ", ".join(valor(x) for x in v) + "]"
        return json.dumps(v, ensure_ascii=False)

    def tabla(d: Mapping[str, Any], camino: str) -> list[str]:
        lineas = [f"[{camino}]"] if camino else []
        subtablas = {k: v for k, v in d.items() if isinstance(v, Mapping) and k != "filtro"}
        lineas += [f"{k} = {valor(v)}" for k, v in d.items() if k not in subtablas]
        for k, v in subtablas.items():
            nombre = f"{camino}.{k}" if camino else k
            # una tabla que solo agrupa a otras no necesita cabecera
            solo_grupo = bool(v) and all(isinstance(x, Mapping) for x in v.values())
            lineas += ["", *(tabla(v, nombre)[1:] if solo_grupo else tabla(v, nombre))]
        return lineas

    return "\n".join(tabla(cfg, "")).strip() + "\n"


def guarda(ruta: Path, cfg: Mapping[str, Any], secretos: Mapping[str, str]) -> Config:
    """Escribe los dos ficheros con permisos cerrados y de forma que nunca queden a medias."""

    def escribe(destino: Path, texto: str) -> None:
        tmp = destino.with_name(destino.name + ".nuevo")
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            f.write(texto)
        tmp.replace(destino)

    config = interpreta(cfg)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    escribe(ruta.with_name("secretos.env"), "".join(f"{k}={v}\n" for k, v in secretos.items()))
    escribe(ruta, "# Generado por el panel de Centinela. Se puede editar a mano.\n" + a_toml(cfg))
    return config
