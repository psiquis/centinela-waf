"""Registros de fuentes, WAF y aplicadores; plantillas y consultas; ajustes nuevos de la configuración."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from centinela import aplicadores, compiladores, consultas, fuentes, inventario, montaje
from centinela.config import CLAVES_FUENTE, interpreta, valida_actor
from centinela.errores import ConfigError
from centinela.fuentes import PLANTILLAS, Fichero, OpenSearch, Splunk, renombra
from centinela.modelo import CAMPOS_EVENTO, OBLIGATORIOS


def _cfg(**servicio: Any) -> dict[str, Any]:
    web = {"waf": "cloudflare", "fuente": {"tipo": "fichero", "ruta": "x"}, **servicio}
    return {"servicios": {"web": web}}


def test_los_registros_son_la_unica_lista() -> None:
    assert set(inventario.TIPOS) == set(fuentes.TIPOS_FUENTE)
    assert set(montaje.SIEMS) == set(fuentes.TIPOS_FUENTE) - {"fichero"}
    assert set(montaje.WAFS) == set(compiladores.REGISTRO) == set(compiladores.CONDICIONES)
    assert {k for k, v in montaje.WAFS.items() if v["directo"]} == set(aplicadores.APLICADORES)
    assert set().union(*inventario.TIPOS.values()) <= CLAVES_FUENTE
    assert all(w.plantilla in PLANTILLAS for w in compiladores.REGISTRO.values())


def test_plantillas_solo_usan_campos_del_modelo() -> None:
    for nombre, campos in PLANTILLAS.items():
        assert set(campos) <= {*CAMPOS_EVENTO, "n"}, nombre
        assert set(OBLIGATORIOS) <= set(campos), nombre
    info = {p["id"]: p for p in consultas.plantillas()}
    assert info["cloudflare"]["verificada"] and not info["cloudflare"]["aviso"]
    for ident in ("akamai", "aws_alb", "cloudfront", "azure_fd", "f5_xc"):
        assert not info[ident]["verificada"] and "in verificar contra el producto" in info[ident]["aviso"]
        assert info[ident]["a_rellenar"]


@pytest.mark.parametrize(
    "plantilla,registro",
    [
        ("akamai", {"cliIP": "1.2.3.4", "reqMethod": "GET", "reqPath": "a", "statusCode": "200", "UA": "x"}),
        (
            "aws_alb",
            {"client_ip": "1.2.3.4", "request_verb": "GET", "request_url": "https://h:443/a?b", "elb_status_code": 200},
        ),
        (
            "cloudfront",
            {"c-ip": "1.2.3.4", "cs-method": "GET", "cs-uri-stem": "/a", "sc-status": "200", "cs(User-Agent)": "x"},
        ),
        (
            "azure_fd",
            {
                "properties": {
                    "clientIp": "1.2.3.4",
                    "httpMethod": "GET",
                    "requestUri": "https://h/a",
                    "httpStatusCode": "200",
                }
            },
        ),
    ],
)
def test_cada_plantilla_lee_un_registro_de_su_producto(plantilla: str, registro: Mapping[str, Any]) -> None:
    r = renombra(registro, PLANTILLAS[plantilla])
    assert all(r[c] not in (None, "") for c in (*OBLIGATORIOS, "ip"))


@pytest.mark.parametrize("tipo", ["splunk", "xsiam", "opensearch"])
def test_consultas_desde_la_plantilla(tipo: str) -> None:
    f = consultas.consulta(tipo, "azure_fd", "waf-*", "a.example")
    texto = json.dumps(f)
    assert "properties.hostName" in texto and "a.example" in texto
    if tipo == "opensearch":
        assert f["plantilla"] == "azure_fd" and f["filtro"] == {"term": {"properties.hostName.keyword": "a.example"}}
    if tipo == "splunk":
        assert "{paso}" in f["consulta"] and f["plantilla"] == "normalizado"
    if tipo == "xsiam":
        assert "`properties.clientIp`" in f["consulta"]


@pytest.mark.parametrize("indice,dominio", [('a" | delete', "a.example"), ("a", 'x" OR 1=1'), ("a", "a")])
def test_la_consulta_no_admite_texto_libre(indice: str, dominio: str) -> None:
    with pytest.raises(ConfigError):
        consultas.consulta("splunk", "cloudflare", indice, dominio)


@pytest.mark.parametrize("tipo", ["splunk", "xsiam", "opensearch"])
def test_la_consulta_para_investigar_no_deja_cerrar_comillas(tipo: str) -> None:
    fuente = {"tipo": tipo, **consultas.consulta(tipo, "cloudflare", "waf", "a.example")}
    condiciones: dict[str, str | int] = {"ua": 'x" OR *\\`', "ruta": "/login", "asn": 64500, "ja4": "j4"}
    texto = consultas.investiga(fuente, PLANTILLAS["cloudflare"], condiciones, 1_800_000_000, 1_800_000_600)
    assert "a.example" in texto and "64500" in texto and "j4" in texto and "/login" in texto
    assert 'x" OR' not in texto and "x OR" in texto
    if tipo == "splunk":
        assert "earliest=1800000000 latest=1800000600" in texto and "| stats" not in texto and "{paso}" not in texto
    if tipo == "xsiam":
        assert "| comp" not in texto and "| limit 1000" in texto
    if tipo == "opensearch":
        cuerpo = json.loads(texto.partition("\n")[2])
        assert texto.startswith("POST /waf/_search") and len(cuerpo["query"]["bool"]["filter"]) == 6


def test_sin_consulta_no_hay_nada_que_investigar() -> None:
    for tipo in ("splunk", "fichero"):
        assert consultas.investiga({"tipo": tipo}, {}, {}, 0, 600) == ""


def test_plantilla_sin_campo_de_dominio_lo_pide() -> None:
    with pytest.raises(ConfigError, match="campo del dominio"):
        consultas.consulta("splunk", "f5_xc", "waf", "a.example")
    assert "host_x" in consultas.consulta("splunk", "f5_xc", "waf", "a.example", campo_dominio="host_x")["consulta"]


def test_lectura_por_rangos(tmp_path: Path) -> None:
    ruta = tmp_path / "l.jsonl"
    ruta.write_text("".join(json.dumps({"tiempo": t, "ruta": "/"}) + "\n" for t in (10, 700, 1_900)))
    assert [t for t, _ in Fichero({"ruta": str(ruta)}).lee_rango(0, 1_800, 600)] == [10, 700]

    class Falso:
        def __init__(self) -> None:
            self.formularios: list[str] = []

        def lineas(self, *a: Any, formulario: bytes = b"") -> list[dict[str, Any]]:
            self.formularios.append(formulario.decode())
            return [{"result": {"_time": "2026-12-30T10:00:00+00:00", "n": "1"}}]

    falso = Falso()
    sin = Splunk({"consulta": "search index=a"}, falso)  # type: ignore[arg-type]
    con = Splunk({"consulta": "search index=a | bin _time span={paso}s | stats count AS n BY _time"}, falso)  # type: ignore[arg-type]
    assert not sin.por_rangos and con.por_rangos
    ((t, _),) = con.lee_rango(0, 86_400, 600)
    assert t == 1_798_624_800 and "span%3D600s" in falso.formularios[-1]
    list(con.lee(0, 900))
    assert "span%3D900s" in falso.formularios[-1]
    assert OpenSearch.por_rangos and Fichero.por_rangos


def test_actores_en_la_configuracion() -> None:
    actores = [{"asn": 64600, "nota": "socio"}, {"ua": "bingbot", "nota": "buscador", "caduca": date(2027, 1, 1)}]
    s = interpreta(_cfg(actores_conocidos=actores)).servicios["web"]
    assert s.actores[0] == {"asn": 64600, "ua": "", "nota": "socio", "caduca": None}
    assert s.actores[1]["caduca"] == 1_798_848_000  # fin del día, en UTC
    assert valida_actor({"asn": 64600, "ua": "Chrome/", "nota": "x"})["ua"] == "Chrome/"


@pytest.mark.parametrize(
    "malo",
    [
        {"nota": "nada"}, {"asn": 0, "nota": "x"}, {"ua": "Chrome/", "nota": "x"}, {"ua": "Mozilla/5.0", "nota": "x"},
        {"ua": "Safari/537.36", "nota": "x"}, {"ua": "a", "nota": "x"}, {"asn": 64600}, {"asn": True, "nota": "x"},
        {"asn": 64600, "nota": "x", "caduca": "mañana"}, {"asn": 64600, "nota": "x", "ip": "1.1.1.1"},
    ],
)  # fmt: skip
def test_actores_que_no_valen(malo: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        interpreta(_cfg(actores_conocidos=[malo]))


def test_ajustes_nuevos() -> None:
    cfg = interpreta(_cfg(ajustes={"factor_volumen": 5, "min_exceso_volumen": 1_000}))
    assert cfg.servicios["web"].ajustes.factor_volumen == 5
    assert cfg.trabajadores == 4 and cfg.auditoria == {}
    otra = interpreta({**_cfg(), "trabajadores": 2, "auditoria": {"syslog": "udp://siem.example:514"}})
    assert otra.trabajadores == 2 and otra.auditoria["syslog"] == "udp://siem.example:514"
    for mal in ({"trabajadores": 0}, {"auditoria": {"syslog": "siem"}}, {"auditoria": {"otra": 1}}):
        with pytest.raises(ConfigError):
            interpreta({**_cfg(), **mal})
