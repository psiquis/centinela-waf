"""Traduce la regla neutra al dialecto de cada WAF.

Ninguna función habla con el WAF: devuelven un texto para que lo revise y lo aplique una persona.
"""

from __future__ import annotations

import json
import re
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


# Acciones que se pueden pedir a cada WAF. La primera, la de menor impacto, es la de fábrica.
ACCIONES: dict[str, tuple[str, ...]] = {
    "cloudflare": ("log", "managed_challenge", "block"),
    "f5_xc": ("NEXT_POLICY", "DENY"),
}
VISIBLES = frozenset(("managed_challenge", "block", "DENY"))  # las que nota quien visita la web
BLOQUEOS = frozenset(("block", "DENY"))
_OPCIONES: dict[str, tuple[str, ...]] = {
    "cloudflare": ("accion",),
    "aws": ("prioridad",),
    "azure_fd": ("prioridad",),
    "akamai": ("listas_asn",),
    "f5_xc": ("accion",),
}
_PRIORIDAD = {"aws": (0, 10_000_000), "azure_fd": (1, 1_000_000)}
_LISTA_ASN = re.compile(r"[A-Za-z0-9_.-]{1,100}")


def accion_de(waf: str, opciones: Mapping[str, Any]) -> str:
    """La acción con la que saldrá la regla."""
    fijas = {"aws": "Count", "azure_fd": "Log", "akamai": "alert"}
    return str(opciones.get("accion", ACCIONES[waf][0])) if waf in ACCIONES else fijas[waf]


def valida_opciones(waf: str, opciones: Any) -> dict[str, Any]:
    """De aquí salen textos que van a un WAF: cada valor, de su tipo y de una lista o un rango cerrados."""

    def mal(texto: str, claro: str) -> ConfigError:
        return ConfigError(f"opciones_waf: {texto}", claro=claro)

    if not isinstance(opciones, Mapping):
        raise mal("se esperaba una tabla", "Las opciones del WAF no tienen el formato esperado.")
    if sobran := set(opciones) - set(_OPCIONES[waf]):
        admite = ", ".join(_OPCIONES[waf])
        texto = f"claves desconocidas para {waf}: {', '.join(sorted(map(str, sobran)))}. Valen: {admite}"
        raise mal(texto, "Alguna opción no vale para ese WAF.")
    fuera = dict(opciones)
    if "accion" in fuera and fuera["accion"] not in ACCIONES[waf]:
        claro = "La acción de la regla no es válida para ese WAF."
        raise mal(f"accion: opciones para {waf}: {', '.join(ACCIONES[waf])}", claro)
    if "prioridad" in fuera:
        minimo, maximo = _PRIORIDAD[waf]
        if type(fuera["prioridad"]) is not int or not minimo <= fuera["prioridad"] <= maximo:
            claro = f"La prioridad de la regla debe ser un número entero entre {minimo} y {maximo}."
            raise mal(f"prioridad: entero entre {minimo} y {maximo}", claro)
    if "listas_asn" in fuera:
        listas = fuera["listas_asn"]
        if not isinstance(listas, Mapping) or not all(
            isinstance(k, str) and k.isascii() and k.isdigit() and isinstance(v, str) and _LISTA_ASN.fullmatch(v)
            for k, v in listas.items()
        ):
            claro = "Las listas de ASN de Akamai no son válidas: número de ASN e identificador de la lista."
            raise mal('listas_asn: { "64500" = "identificador_de_la_lista" }', claro)
    return fuera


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
    accion = accion_de("cloudflare", op)
    avisos = [f"No caduca sola en Cloudflare. Retírala el {_iso(fin)}."]
    if accion == "log":
        avisos.append("Solo registra. La acción log necesita plan Enterprise: sin él Cloudflare la rechaza.")
    elif accion == "managed_challenge":
        avisos.append("Managed challenge afecta al visitante. Con plan Enterprise puedes empezar en log.")
    else:
        avisos.append("Block corta las peticiones desde el primer momento.")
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
    accion = accion_de("f5_xc", op)
    spec: dict[str, Any] = {"action": accion, "expiration_timestamp": _iso(fin)}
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
    if accion == "DENY":
        avisos = [
            "Esta regla bloquea desde el primer momento.",
            "Pruébala antes en un balanceador de preproducción y colócala antes de la regla que permite el resto.",
        ]
    else:
        avisos = [
            "Sale con NEXT_POLICY: no bloquea. F5 no ofrece en las service policies una acción que solo registre.",
            "Lo que coincida salta el resto de la política: ponla al final, detrás de las reglas que bloquean.",
            "Para bloquear, el servicio tiene que pedir la acción DENY y permitir el bloqueo.",
        ]
    return ReglaCompilada("f5_xc", _json({"metadata": {"name": nombre}, "spec": spec}), accion, avisos)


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
