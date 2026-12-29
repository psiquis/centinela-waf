"""Lectura y validación de la configuración. Una clave mal escrita es un error, no un aviso."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from centinela.compiladores import CONDICIONES
from centinela.errores import ConfigError
from centinela.fuentes import PLANTILLAS
from centinela.modelo import CAMPOS, RUTA, TOKEN_UA, Regla
from centinela.motor import Ajustes


@dataclass(frozen=True)
class Servicio:
    nombre: str
    waf: str
    fuente: dict[str, Any]
    campos: dict[str, str]
    rutas: tuple[str, ...]
    sensibles: tuple[str, ...]
    tokens_ua: tuple[str, ...]
    admitidas: tuple[str, ...]
    excepciones: tuple[Regla, ...]
    ajustes: Ajustes
    opciones_waf: dict[str, Any]
    ventana_minutos: int = 10
    retraso_minutos: int = 5
    dias_base: int = 7
    min_dias_base: float = 6.0
    max_eventos: int = 500_000


@dataclass(frozen=True)
class Config:
    base_datos: str
    caducidad_horas: int
    silencio_horas: int
    servicios: dict[str, Servicio]
    llm: dict[str, Any] | None = None
    avisos: list[dict[str, Any]] = field(default_factory=list)


def _claves(donde: str, datos: Any, permitidas: set[str]) -> dict[str, Any]:
    if not isinstance(datos, dict):
        raise ConfigError(f"{donde}: se esperaba una tabla")
    sobran = set(datos) - permitidas
    if sobran:
        raise ConfigError(f"{donde}: claves desconocidas: {', '.join(sorted(sobran))}")
    return datos


def _numero(donde: str, v: Any, tipo: type, minimo: float, maximo: float) -> Any:
    if isinstance(v, bool) or not isinstance(v, int if tipo is int else (int, float)) or not minimo <= v <= maximo:
        raise ConfigError(f"{donde}: debe ser un número entre {minimo:g} y {maximo:g}")
    return tipo(v)


def _textos(donde: str, v: Any, patron: re.Pattern[str]) -> tuple[str, ...]:
    if not isinstance(v, list) or not all(isinstance(x, str) and patron.fullmatch(x) for x in v):
        raise ConfigError(f"{donde}: contiene algún valor no válido")
    return tuple(v)


LIMITES_AJUSTES: dict[str, tuple[type, float, float]] = {
    "max_colateral": (float, 0.00001, 0.01),
    "min_cobertura": (float, 0.1, 1),
    "min_efecto": (float, 0.1, 3),
    "min_cuota": (float, 0.001, 0.5),
    "min_peticiones": (int, 10, 1_000_000),
    "min_senales": (int, 1, 5),
    "min_base": (int, 5_000, 1_000_000_000),
}
CLAVES_FUENTE = {
    "tipo", "url", "consulta", "secreto_env", "usuario", "ca", "permitir_http", "espera", "indice", "campo_tiempo",
    "pagina", "filtro", "clave_id", "tipo_clave", "espera_maxima", "pausa", "ruta", "plantilla", "campos",
}  # fmt: skip


def _servicio(nombre: str, d: Any) -> Servicio:
    q = f"servicios.{nombre}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", nombre):
        raise ConfigError(f"{q}: usa minúsculas, números y guiones")
    d = _claves(q, d, {
        "waf", "fuente", "rutas", "rutas_sensibles", "tokens_ua", "condiciones", "excepciones", "ajustes",
        "opciones_waf", "ventana_minutos", "retraso_minutos", "dias_base", "min_dias_base", "max_eventos",
    })  # fmt: skip
    waf = d.get("waf")
    if waf not in CONDICIONES:
        raise ConfigError(f"{q}.waf: opciones: {', '.join(CONDICIONES)}")
    fuente = _claves(f"{q}.fuente", d.get("fuente"), CLAVES_FUENTE)
    plantilla = fuente.get("plantilla", "normalizado")
    if plantilla not in PLANTILLAS:
        raise ConfigError(f"{q}.fuente.plantilla: opciones: {', '.join(PLANTILLAS)}")
    propios = _claves(f"{q}.fuente.campos", fuente.get("campos", {}), set(PLANTILLAS["normalizado"]))
    if not all(isinstance(v, str) and v for v in propios.values()):
        raise ConfigError(f"{q}.fuente.campos: cada campo debe ser un texto")
    sensibles = _textos(f"{q}.rutas_sensibles", d.get("rutas_sensibles", []), RUTA)
    rutas = tuple(dict.fromkeys((*_textos(f"{q}.rutas", d.get("rutas", []), RUTA), *sensibles)))
    if "/" in rutas:
        raise ConfigError(f"{q}.rutas: '/' casa con todo, pon prefijos concretos")
    admitidas = tuple(d.get("condiciones", CONDICIONES[waf]))
    if not admitidas or not set(admitidas) <= set(CONDICIONES[waf]):
        raise ConfigError(f"{q}.condiciones: para {waf} solo valen {', '.join(CONDICIONES[waf])}")
    aj = _claves(f"{q}.ajustes", d.get("ajustes", {}), {f.name for f in fields(Ajustes)})
    try:
        excepciones = tuple(Regla.de(_claves(f"{q}.excepciones", e, set(CAMPOS))) for e in d.get("excepciones", []))
    except ValueError as e:
        raise ConfigError(f"{q}.excepciones: {e}") from e
    tokens = _textos(f"{q}.tokens_ua", d.get("tokens_ua", []), TOKEN_UA)
    # una excepción con un token o una ruta que no se registran no protegería nada
    extra_ua = [str(r.dic()["ua"]) for r in excepciones if "ua" in r.dic()]
    extra_ruta = [str(r.dic()["ruta"]) for r in excepciones if "ruta" in r.dic()]
    ventana = _numero(f"{q}.ventana_minutos", d.get("ventana_minutos", 10), int, 1, 1_440)
    if 1_440 % ventana:
        raise ConfigError(f"{q}.ventana_minutos: debe dividir el día en partes iguales (10, 15, 60...)")
    dias = _numero(f"{q}.dias_base", d.get("dias_base", 7), int, 1, 60)
    return Servicio(
        nombre=nombre, waf=waf, fuente=fuente, campos={**PLANTILLAS[plantilla], **propios},
        rutas=tuple(dict.fromkeys((*rutas, *extra_ruta))), sensibles=sensibles,
        tokens_ua=tuple(dict.fromkeys((*tokens, *extra_ua))), admitidas=admitidas, excepciones=excepciones,
        ajustes=Ajustes(**{k: _numero(f"{q}.ajustes.{k}", v, *LIMITES_AJUSTES[k]) for k, v in aj.items()}),
        opciones_waf=_claves(f"{q}.opciones_waf", d.get("opciones_waf", {}), {"accion", "prioridad", "listas_asn"}),
        ventana_minutos=ventana, dias_base=dias,
        retraso_minutos=_numero(f"{q}.retraso_minutos", d.get("retraso_minutos", 5), int, 0, 1_440),
        min_dias_base=_numero(f"{q}.min_dias_base", d.get("min_dias_base", dias * 6 / 7), float, 0, dias),
        max_eventos=_numero(f"{q}.max_eventos", d.get("max_eventos", 500_000), int, 1_000, 10_000_000),
    )  # fmt: skip


def interpreta(d: Any) -> Config:
    d = _claves("configuración", d, {"base_datos", "caducidad_horas", "silencio_horas", "servicios", "llm", "avisos"})
    servicios = d.get("servicios")
    if not isinstance(servicios, dict) or not servicios:
        raise ConfigError("hace falta al menos un servicio: [servicios.nombre]")
    llm = d.get("llm")
    if llm is not None:
        _claves("llm", llm, {"tipo", "modelo", "url", "secreto_env", "ca", "permitir_http", "espera"})
    avisos = d.get("avisos", [])
    if not isinstance(avisos, list):
        raise ConfigError("avisos: se esperaba [[avisos]]")
    for a in avisos:
        _claves("avisos", a, {"tipo", "url_env", "firma_env", "ca", "permitir_http"})
    return Config(
        base_datos=str(d.get("base_datos", "centinela.db")),
        caducidad_horas=_numero("caducidad_horas", d.get("caducidad_horas", 24), int, 1, 720),
        silencio_horas=_numero("silencio_horas", d.get("silencio_horas", 6), int, 0, 720),
        servicios={n: _servicio(n, s) for n, s in servicios.items()}, llm=llm, avisos=avisos,
    )  # fmt: skip


def carga(ruta: str | Path, entorno: Mapping[str, str] | None = None) -> Config:
    entorno = os.environ if entorno is None else entorno
    try:
        with open(ruta, "rb") as f:
            datos = tomllib.load(f)
    except OSError as e:
        raise ConfigError(f"no se puede leer {ruta}: {e.strerror}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{ruta}: {e}") from e
    if entorno.get("CENTINELA_BASE_DATOS"):
        datos["base_datos"] = entorno["CENTINELA_BASE_DATOS"]
    return interpreta(datos)
