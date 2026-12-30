"""Plantillas de campos y consultas de partida para cada SIEM. Es el único sitio donde se escriben."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from centinela.errores import ConfigError
from centinela.fuentes import PLANTILLAS
from centinela.modelo import CAMPOS_EVENTO, OBLIGATORIOS

DOMINIO = re.compile(r"(?=.{4,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+")
INDICE = re.compile(r"[A-Za-z0-9_.*:-]{1,100}")
CAMPO_LOG = re.compile(r"[A-Za-z_][A-Za-z0-9_.()-]{0,99}")
SIN_VERIFICAR = "Sin verificar contra el producto: revisa los nombres de campo."
_PARAMETROS = ("ip", "asn", "ja4", "ua", "accion_waf")  # pueden venir vacíos sin que se pierda el registro

# identificador -> (nombre, campo que lleva el dominio, verificada, nota)
_INFO: dict[str, tuple[str, str, bool, str]] = {
    "cloudflare": ("Cloudflare Logpush (http_requests)", "ClientRequestHost", True, ""),
    "akamai": ("Akamai DataStream 2", "reqHost", False, ""),
    "aws_alb": (
        "AWS ALB (columnas de la tabla de Athena)", "domain_name", False,
        "Los logs de AWS WAF no llevan el estado de la respuesta: usa los del balanceador o los de CloudFront.",
    ),
    "cloudfront": ("AWS CloudFront (logs estándar)", "x-host-header", False, ""),
    "azure_fd": (
        "Azure Front Door (FrontDoorAccessLog)", "properties.hostName", False,
        "La acción del WAF va en otro log (FrontDoorWebApplicationFirewallLog): para usarla hay que cruzarlos.",
    ),
    "f5_xc": ("F5 Distributed Cloud", "", False, ""),
    "normalizado": ("Nombres ya normalizados", "host", True, ""),
}  # fmt: skip


def plantillas() -> list[dict[str, Any]]:
    fuera = []
    for ident, (nombre, dominio, verificada, nota) in _INFO.items():
        campos = PLANTILLAS[ident]
        aviso = " ".join(x for x in ("" if verificada else SIN_VERIFICAR, nota) if x)
        fuera.append({
            "id": ident, "nombre": nombre, "campos": campos, "campo_dominio": dominio, "verificada": verificada,
            "a_rellenar": [c for c in CAMPOS_EVENTO if c not in campos], "obligatorios": list(OBLIGATORIOS),
            "aviso": aviso,
        })  # fmt: skip
    return fuera


def _xql(campo: str) -> str:
    return campo if re.fullmatch(r"[A-Za-z_]\w*", campo) else f"`{campo}`"


def consulta(
    tipo: str, plantilla: str, indice: str, dominio: str, *, campo_dominio: str = "", campo_tiempo: str = ""
) -> dict[str, Any]:
    """Las claves de ``fuente`` para leer un dominio. Nada de lo que entra puede cerrar unas comillas."""
    if plantilla not in _INFO:
        raise ConfigError(f"plantilla desconocida: {plantilla}", claro="El formato de los campos no es válido.")
    if not INDICE.fullmatch(indice):
        raise ConfigError("indica el índice o el dataset, solo con letras, números y . _ * : -")
    if not DOMINIO.fullmatch(dominio):
        raise ConfigError(f"dominio no válido: {dominio[:60]}")
    campo = campo_dominio or _INFO[plantilla][1]
    if not campo or not CAMPO_LOG.fullmatch(campo):
        raise ConfigError("indica el campo del dominio en el log")
    campos = {k: v for k, v in PLANTILLAS[plantilla].items() if k != "n"}
    if tipo == "splunk":
        renombres = ", ".join(f'"{v}" AS {k}' for k, v in campos.items() if k != v)
        vacios = " ".join(k for k in campos if k in _PARAMETROS)
        lineas = [f'search index={indice} {campo}="{dominio}"']
        lineas += [f"| rename {renombres}"] if renombres else []
        lineas += [
            f'| fillnull value="" {vacios}',
            "| bin _time span={paso}s",
            f"| stats count AS n BY _time {' '.join(campos)}",
        ]
        return {"plantilla": "normalizado", "consulta": "\n".join(lineas)}
    if tipo == "xsiam":
        por = ", ".join(_xql(v) for v in campos.values())
        texto = f'dataset = {indice}\n| filter {_xql(campo)} = "{dominio}"\n| comp count() as n by {por}'
        return {"plantilla": plantilla, "consulta": texto}
    if tipo == "opensearch":
        return {
            "plantilla": plantilla, "indice": indice, "campo_tiempo": campo_tiempo or "@timestamp",
            "filtro": {"term": {campo if campo.endswith(".keyword") else f"{campo}.keyword": dominio}},
        }  # fmt: skip
    raise ConfigError(f"no hay consulta para {tipo}", claro="Ese origen no usa consulta.")


def _limpio(valor: str | int) -> str:
    return "".join(c for c in str(valor) if c.isprintable() and c not in '"\\`*')


def investiga(
    fuente: dict[str, Any], campos: dict[str, str], condiciones: dict[str, str | int], desde: int, hasta: int
) -> str:
    """Una consulta lista para pegar en el SIEM con el tráfico de una alerta. «» si el origen no tiene.

    Parte de la consulta o el filtro del servicio, así que respeta su índice y su dominio. Las condiciones
    cuyo campo no está en la plantilla se quedan fuera.
    """
    tipo = fuente.get("tipo")
    usables = {k: _limpio(v) for k, v in condiciones.items() if campos.get(k)}
    if tipo == "splunk":
        base = []
        for linea in str(fuente.get("consulta", "")).strip().splitlines():
            if linea.lstrip().startswith(("| stats", "| bin")):
                break
            base.append(linea)
        if not base:
            return ""
        base[0] += f" earliest={desde} latest={hasta}"
        patron = {"ua": "*{}*", "ruta": "{}*"}
        base += [f'| search {campos[k]}="{patron.get(k, "{}").format(v)}"' for k, v in usables.items()]
        return "\n".join([*base, "| head 1000"])
    if tipo == "xsiam":
        base = []
        for linea in str(fuente.get("consulta", "")).strip().splitlines():
            if linea.lstrip().startswith("| comp"):
                break
            base.append(linea)
        for k, v in usables.items():
            if k == "asn":
                base.append(f"| filter {_xql(campos[k])} = {int(v)}")
            else:
                operador = "contains" if k in ("ua", "ruta") else "="
                base.append(f'| filter {_xql(campos[k])} {operador} "{v}"')
        periodo = f"// periodo: {_fecha(desde)} a {_fecha(hasta)} (elígelo en el selector de tiempo)"
        return "\n".join([periodo, *base, "| limit 1000"]) if base else ""
    if tipo == "opensearch":
        tiempo = str(fuente.get("campo_tiempo") or "@timestamp")
        rango = {"gte": desde * 1000, "lt": hasta * 1000, "format": "epoch_millis"}
        filtros: list[Any] = [{"range": {tiempo: rango}}]
        if fuente.get("filtro"):
            filtros.append(fuente["filtro"])
        for k, v in usables.items():
            if k == "asn":
                filtros.append({"term": {campos[k]: int(v)}})
            elif k == "ua":
                filtros.append({"wildcard": {f"{campos[k]}.keyword": f"*{v}*"}})
            elif k == "ruta":
                filtros.append({"prefix": {f"{campos[k]}.keyword": v}})
            else:
                filtros.append({"term": {f"{campos[k]}.keyword": v}})
        cuerpo = {"size": 100, "query": {"bool": {"filter": filtros}}}
        return f"POST /{fuente.get('indice', '*')}/_search\n{json.dumps(cuerpo, indent=2, ensure_ascii=False)}"
    return ""


def _fecha(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M UTC")
