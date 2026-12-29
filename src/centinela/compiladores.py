"""Traduce la regla neutra al dialecto de cada WAF.

Ninguna función habla con el WAF: devuelven un texto para que lo revise y lo aplique una persona.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from centinela.errores import ConfigError
from centinela.modelo import CAMPOS, Regla

# Condiciones que cada WAF expresa con el mismo significado con el que se han probado.
# Azure compara RequestUri, que no equivale a "la ruta empieza por", y la documentación de
# Akamai no aclara cómo trata pathMatch los segmentos. En ambos, la ruta se queda fuera.
CONDICIONES: dict[str, tuple[str, ...]] = {
    "cloudflare": CAMPOS,
    "aws": CAMPOS,
    "f5_xc": CAMPOS,
    "akamai": ("ja4", "asn", "ua", "metodo"),
    "azure_fd": ("ja4", "asn", "ua", "metodo"),
}


@dataclass
class ReglaCompilada:
    waf: str
    cuerpo: str
    accion: str
    avisos: list[str] = field(default_factory=list)


def _json(x: Any) -> str:
    return json.dumps(x, indent=2, ensure_ascii=False)


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cloudflare(r: Mapping[str, Any], nombre: str, op: Mapping[str, Any], fin: datetime) -> ReglaCompilada:
    formato = {
        "ja4": 'cf.bot_management.ja4 eq "{}"',
        "asn": "ip.src.asnum eq {}",
        "metodo": 'http.request.method eq "{}"',
        "ua": 'http.user_agent contains "{}"',
        "ruta": 'starts_with(http.request.uri.path, "{}")',
    }
    accion = op.get("accion", "managed_challenge")
    avisos = [f"No caduca sola en Cloudflare. Retírala el {_iso(fin)}."]
    if accion == "managed_challenge":
        avisos.append("Managed challenge afecta al visitante. Con plan Enterprise puedes empezar en log.")
    if "ja4" in r:
        avisos.append("El campo JA4 necesita Bot Management en un plan Enterprise.")
    return ReglaCompilada(
        "cloudflare", "(" + " and ".join(formato[c].format(v) for c, v in r.items()) + ")", accion, avisos
    )


def _aws(r: Mapping[str, Any], nombre: str, op: Mapping[str, Any], fin: datetime) -> ReglaCompilada:
    def compara(campo: dict[str, Any], posicion: str, valor: str) -> dict[str, Any]:
        return {"ByteMatchStatement": {
            "FieldToMatch": campo, "PositionalConstraint": posicion, "SearchString": valor,
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}  # fmt: skip

    hacer: dict[str, Callable[[Any], dict[str, Any]]] = {
        "ja4": lambda v: compara({"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}, "EXACTLY", v),
        "asn": lambda v: {"AsnMatchStatement": {"AsnList": [v]}},
        "metodo": lambda v: compara({"Method": {}}, "EXACTLY", v),
        "ua": lambda v: compara({"SingleHeader": {"Name": "user-agent"}}, "CONTAINS", v),
        "ruta": lambda v: compara({"UriPath": {}}, "STARTS_WITH", v),
    }
    partes = [hacer[c](v) for c, v in r.items()]
    regla = {
        "Name": nombre,
        "Priority": int(op.get("prioridad", 0)),
        "Statement": partes[0] if len(partes) == 1 else {"AndStatement": {"Statements": partes}},
        "Action": {"Count": {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": nombre},
    }  # fmt: skip
    avisos = [f"No caduca sola en AWS. Retírala el {_iso(fin)}.", "Ajusta Priority a un hueco libre de tu web ACL."]
    return ReglaCompilada("aws", _json(regla), "Count", avisos)


def _azure(r: Mapping[str, Any], nombre: str, op: Mapping[str, Any], fin: datetime) -> ReglaCompilada:
    hacer: dict[str, tuple[str, str, str | None]] = {
        "ja4": ("JA4", "ClientFingerprint", None),
        "asn": ("RemoteAddr", "AsnMatch", None),
        "metodo": ("RequestMethod", "Equal", None),
        "ua": ("RequestHeader", "Contains", "User-Agent"),
    }
    cond = []
    for c, v in r.items():
        variable, operador, selector = hacer[c]
        cond.append({
            "matchVariable": variable, **({"selector": selector} if selector else {}),
            "operator": operador, "negateCondition": False, "matchValue": [str(v)]})  # fmt: skip
    regla = {
        "name": "".join(x for x in nombre.title() if x.isalnum()),
        "priority": int(op.get("prioridad", 100)), "enabledState": "Enabled",
        "ruleType": "MatchRule", "matchConditions": cond, "action": "Log",
    }  # fmt: skip
    avisos = [f"No caduca sola en Azure. Retírala el {_iso(fin)}."]
    if "asn" in r:
        avisos.append("AsnMatch necesita la API 2026-04-01 o posterior.")
    if "ja4" in r:
        avisos.append("Comprueba que Microsoft ha habilitado JA4 en tu suscripción antes de confiar en la regla.")
    return ReglaCompilada("azure_fd", _json(regla), "Log", avisos)


def _akamai(r: Mapping[str, Any], nombre: str, op: Mapping[str, Any], fin: datetime) -> ReglaCompilada:
    avisos = ["Actívala en la política con la acción alert."]
    cond: list[dict[str, Any]] = []
    for c, v in r.items():
        if c == "ja4":
            cond.append({"type": "clientTlsFingerprintMatch", "positiveMatch": True, "value": [v]})
        elif c == "asn":
            lista = op.get("listas_asn", {}).get(str(v))
            if not lista:
                lista = f"SUSTITUIR_POR_LISTA_ASN_{v}"
                avisos.append(f"Crea antes una client list de tipo ASN con el {v} y pon aquí su identificador.")
            cond.append({"type": "clientListMatch", "positiveMatch": True, "value": [lista]})
        elif c == "metodo":
            cond.append({"type": "requestMethodMatch", "positiveMatch": True, "value": [v]})
        elif c == "ua":
            cond.append({
                "type": "requestHeaderMatch", "positiveMatch": True, "name": ["User-Agent"],
                "value": [f"*{v}*"], "valueWildcard": True, "valueCase": True})  # fmt: skip
    regla = {
        "name": nombre, "operation": "AND", "tag": ["centinela"], "conditions": cond,
        "effectiveTimePeriod": {"startDate": _iso(op["inicio"]), "endDate": _iso(fin)},
    }  # fmt: skip
    return ReglaCompilada("akamai", _json(regla), "alert", avisos)


def _f5(r: Mapping[str, Any], nombre: str, op: Mapping[str, Any], fin: datetime) -> ReglaCompilada:
    spec: dict[str, Any] = {"action": "DENY", "expiration_timestamp": _iso(fin)}
    for c, v in r.items():
        if c == "ja4":
            spec["ja4_tls_fingerprint"] = {"exact_values": [v]}
        elif c == "asn":
            spec["asn_list"] = {"as_numbers": [v]}
        elif c == "metodo":
            spec["http_method"] = {"methods": [v]}
        elif c == "ua":
            patron = str(v).replace(".", r"\.")
            spec["headers"] = [{"name": "User-Agent", "item": {"regex_values": [f".*{patron}.*"]}}]
        elif c == "ruta":
            spec["path"] = {"prefix_values": [v]}
    avisos = [
        "La documentación de service policies solo describe ALLOW y DENY: esta regla bloquea desde el primer momento.",
        "Pruébala antes en un balanceador de preproducción y colócala antes de la regla que permite el resto.",
    ]
    return ReglaCompilada("f5_xc", _json({"metadata": {"name": nombre}, "spec": spec}), "DENY", avisos)


_COMPILA = {"cloudflare": _cloudflare, "aws": _aws, "azure_fd": _azure, "akamai": _akamai, "f5_xc": _f5}


def compila(
    regla: Regla,
    waf: str,
    *,
    nombre: str = "centinela",
    horas: int = 24,
    opciones: Mapping[str, Any] | None = None,
    ahora: datetime | None = None,
    fin: datetime | None = None,
) -> ReglaCompilada:
    """Falla si el WAF no expresa alguna condición. Recortarla daría una regla que nadie ha probado."""
    if waf not in _COMPILA:
        raise ConfigError(f"WAF desconocido: {waf}. Opciones: {', '.join(_COMPILA)}")
    faltan = set(regla.dic()) - set(CONDICIONES[waf])
    if faltan:
        claro = "Este WAF no puede expresar con exactitud alguna condición de la regla."
        raise ConfigError(f"{waf} no expresa con exactitud: {', '.join(sorted(faltan))}", claro=claro)
    inicio = ahora or datetime.now(UTC)
    fin = fin or inicio + timedelta(hours=horas)
    return _COMPILA[waf](regla.dic(), nombre, {**(opciones or {}), "inicio": inicio}, fin)
