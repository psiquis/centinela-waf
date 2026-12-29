"""Las reglas se validan contra los esquemas que publican los fabricantes cuando existen."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

import botocore.session
import pytest
from azure.mgmt.frontdoor import models as az
from botocore.validate import ParamValidator

from centinela.compiladores import CONDICIONES, compila
from centinela.errores import ConfigError
from centinela.evaluacion import tabla
from centinela.modelo import Regla
from centinela.simulador import CENTRO, GO, ventana

TODO = {"ja4": GO, "asn": CENTRO[0], "ua": "Chrome/", "metodo": "GET", "ruta": "/api/"}
AHORA = datetime(2027, 1, 1, tzinfo=UTC)


def regla(waf: str) -> Regla:
    return Regla.de({k: v for k, v in TODO.items() if k in CONDICIONES[waf]})


def test_aws_cumple_el_esquema_de_botocore() -> None:
    r = json.loads(compila(regla("aws"), "aws").cuerpo)
    api = botocore.session.get_session().get_service_model("wafv2")
    informe = ParamValidator().validate(r, api.shape_for("Rule"))
    assert not informe.has_errors(), informe.generate_report()
    assert r["Action"] == {"Count": {}}
    una = json.loads(compila(Regla.de({"asn": 1}), "aws").cuerpo)
    assert "AndStatement" not in una["Statement"]


def test_azure_cumple_el_sdk() -> None:
    r = json.loads(compila(regla("azure_fd"), "azure_fd").cuerpo)
    assert re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", r["name"]) and r["action"] == az.ActionType.LOG.value
    variables, operadores = {v.value for v in az.MatchVariable}, {v.value for v in az.Operator}
    for c in r["matchConditions"]:
        assert c["matchVariable"] in variables and c["operator"] in operadores
        assert all(isinstance(v, str) for v in c["matchValue"])


def _cloudflare(expr: str, e: dict[str, Any]) -> bool:
    campos = {"cf.bot_management.ja4": e["ja4"], "ip.src.asnum": e["asn"], "http.request.method": e["metodo"],
              "http.user_agent": e["ua"], "http.request.uri.path": e["ruta"]}  # fmt: skip
    for parte in expr.strip("()").split(" and "):
        if m := re.fullmatch(r'starts_with\((\S+), "(.*)"\)?', parte):
            bien = campos[m[1]].startswith(m[2])
        else:
            campo, op, valor = parte.split(" ", 2)
            valor = json.loads(valor)
            bien = campos[campo] == valor if op == "eq" else valor in campos[campo]
        if not bien:
            return False
    return True


def _aws(s: dict[str, Any], e: dict[str, Any]) -> bool:
    if "AndStatement" in s:
        return all(_aws(x, e) for x in s["AndStatement"]["Statements"])
    if "AsnMatchStatement" in s:
        return e["asn"] in s["AsnMatchStatement"]["AsnList"]
    b = s["ByteMatchStatement"]
    campo = {"JA4Fingerprint": "ja4", "Method": "metodo", "SingleHeader": "ua", "UriPath": "ruta"}[
        next(iter(b["FieldToMatch"]))
    ]
    v, x = b["SearchString"], e[campo]
    return {"EXACTLY": x == v, "CONTAINS": v in x, "STARTS_WITH": x.startswith(v)}[b["PositionalConstraint"]]


@pytest.mark.parametrize(
    "cond",
    [
        {"ja4": GO, "asn": CENTRO[0]},
        {"ua": "Safari/", "metodo": "GET"},
        {"ruta": "/api/"},
        {"ruta": "/login", "metodo": "POST"},
        TODO,
    ],
)
def test_lo_probado_es_lo_que_se_copia(cond: dict[str, Any]) -> None:
    """La regla compilada selecciona exactamente las mismas peticiones que la prueba con histórico."""
    evs = ventana("escaner", 21)
    r = Regla.de(cond)
    esperado = tabla(evs).mascara(r).tolist()
    expr = compila(r, "cloudflare").cuerpo
    assert [_cloudflare(expr, e) for e in evs] == esperado
    st = json.loads(compila(r, "aws").cuerpo)["Statement"]
    assert [_aws(st, e) for e in evs] == esperado


def test_f5_y_akamai_caducan() -> None:
    f5 = json.loads(compila(regla("f5_xc"), "f5_xc", ahora=AHORA).cuerpo)["spec"]
    assert f5["expiration_timestamp"] == "2027-01-02T00:00:00Z" and f5["path"] == {"prefix_values": ["/api/"]}
    assert f5["ja4_tls_fingerprint"] == {"exact_values": [GO]} and f5["asn_list"] == {"as_numbers": [CENTRO[0]]}
    ak = compila(regla("akamai"), "akamai", ahora=AHORA, opciones={"listas_asn": {str(CENTRO[0]): "123_ASN"}})
    d = json.loads(ak.cuerpo)
    assert d["effectiveTimePeriod"] == {"startDate": "2027-01-01T00:00:00Z", "endDate": "2027-01-02T00:00:00Z"}
    assert {"type": "clientListMatch", "positiveMatch": True, "value": ["123_ASN"]} in d["conditions"]
    assert any("client list" in a for a in compila(regla("akamai"), "akamai").avisos)


def test_no_recorta_reglas() -> None:
    for waf in ("akamai", "azure_fd"):
        with pytest.raises(ConfigError, match="ruta"):
            compila(Regla.de({"asn": 1, "ruta": "/login"}), waf)
    with pytest.raises(ConfigError):
        compila(Regla.de({"asn": 1}), "otro")
