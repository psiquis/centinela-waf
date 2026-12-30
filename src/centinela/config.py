"""Lectura y validación de la configuración. Una clave mal escrita es un error, no un aviso."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from centinela.cloudflare import ZONA
from centinela.compiladores import BLOQUEOS, CONDICIONES, accion_de, compila, valida_opciones
from centinela.errores import ConfigError
from centinela.fuentes import PLANTILLAS, TIPOS_FUENTE
from centinela.http import Red
from centinela.modelo import CAMPOS, JA4, RUTA, TOKEN_UA, Regla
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
    zona: str = ""
    dominio: str = ""  # nombre para mostrar
    ventana_minutos: int = 10
    retraso_minutos: int = 5
    dias_base: int = 7
    min_dias_base: float = 6.0
    max_eventos: int = 500_000
    cliente: str = "local"
    secreto_waf_env: str = ""  # token propio para escribir en el WAF; si falta, el de [cloudflare]
    usar_llm: bool = True
    permite_aplicar: bool = False  # Centinela puede crear reglas en el WAF de este servicio
    doble_aprobacion: bool | None = None  # None: sí cuando la acción afecta a los visitantes
    permite_afectar_visitantes: bool = False  # puede crear reglas que no se limitan a registrar
    permite_bloqueo: bool = False  # puede pedir una acción de bloqueo
    actores: tuple[dict[str, Any], ...] = ()  # tráfico conocido que no se toma por ataque

    def corte(self, ahora: int) -> int:
        """El final de la última ventana cerrada cuyos logs ya deberían estar."""
        paso = self.ventana_minutos * 60
        return (ahora - self.retraso_minutos * 60) // paso * paso


@dataclass(frozen=True)
class Config:
    base_datos: str
    caducidad_horas: int
    silencio_horas: int
    servicios: dict[str, Servicio]
    llm: dict[str, Any] | None = None
    avisos: list[dict[str, Any]] = field(default_factory=list)
    cloudflare: dict[str, Any] = field(default_factory=dict)
    soc: bool = False  # el inventario está en la base de datos, no en este fichero
    avisos_clientes: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    errores: dict[str, str] = field(default_factory=dict)  # servicios del inventario que no se pueden arrancar
    retencion_dias: int = 400  # auditoría y alertas cerradas
    red: Red = field(
        default_factory=Red
    )  # destinos internos a los que pueden apuntar las direcciones puestas desde la web
    usar_proxy: bool = False
    inactividad_minutos: int = 60  # sesión sin actividad de la persona
    recordatorio_horas: int = 4  # alerta pendiente que sigue ocurriendo; 0 lo desactiva
    plazo_servicio_segundos: int = 300  # lo que puede ocupar un servicio en cada pasada
    trabajadores: int = 4  # servicios que se vigilan a la vez
    auditoria: dict[str, Any] = field(default_factory=dict)  # a dónde se reenvía la auditoría


# cómo se llama cada número y cada lista para quien no ve la configuración
_NUMEROS_EN_CLARO = {
    "ventana_minutos": "La ventana debe estar entre {} y {} minutos.",
    "retraso_minutos": "El retraso de los logs debe estar entre {} y {} minutos.",
    "dias_base": "Los días de histórico deben estar entre {} y {}.",
    "min_dias_base": "Los días mínimos de histórico deben estar entre {} y {}.",
    "max_eventos": "El máximo de registros por ventana debe estar entre {} y {}.",
}
_LISTAS_EN_CLARO = {
    "rutas": "Alguna de las otras rutas conocidas no es válida: cada una empieza por / y no lleva espacios.",
    "rutas_sensibles": "Alguna ruta sensible no es válida: cada una empieza por / y no lleva espacios.",
    "tokens_ua": "Algún nombre de navegador o herramienta no es válido.",
}
_DESCONOCIDOS = "Se han enviado datos que no se reconocen."


def _claves(donde: str, datos: Any, permitidas: set[str]) -> dict[str, Any]:
    if not isinstance(datos, dict):
        raise ConfigError(f"{donde}: se esperaba una tabla", claro="Algún dato no tiene el formato esperado.")
    sobran = set(datos) - permitidas
    if sobran:
        raise ConfigError(f"{donde}: claves desconocidas: {', '.join(sorted(sobran))}", claro=_DESCONOCIDOS)
    return datos


def _numero(donde: str, v: Any, tipo: type, minimo: float, maximo: float) -> Any:
    if isinstance(v, bool) or not isinstance(v, int if tipo is int else (int, float)) or not minimo <= v <= maximo:
        claro = _NUMEROS_EN_CLARO.get(donde.rpartition(".")[2], "Un ajuste de la detección debe estar entre {} y {}.")
        raise ConfigError(
            f"{donde}: debe ser un número entre {minimo:g} y {maximo:g}",
            claro=claro.format(f"{minimo:g}", f"{maximo:g}"),
        )
    return tipo(v)


def _textos(donde: str, v: Any, patron: re.Pattern[str]) -> tuple[str, ...]:
    if not isinstance(v, list) or not all(isinstance(x, str) and patron.fullmatch(x) for x in v):
        claro = _LISTAS_EN_CLARO.get(donde.rpartition(".")[2], "")
        raise ConfigError(f"{donde}: contiene algún valor no válido", claro=claro)
    return tuple(v)


LIMITES_AJUSTES: dict[str, tuple[type, float, float]] = {
    "max_colateral": (float, 0.00001, 0.01),
    "min_cobertura": (float, 0.1, 1),
    "min_efecto": (float, 0.1, 3),
    "min_cuota": (float, 0.001, 0.5),
    "min_peticiones": (int, 10, 1_000_000),
    "min_senales": (int, 1, 5),
    "min_base": (int, 5_000, 1_000_000_000),
    "min_dias_semana": (int, 7, 60),
    "max_reglas": (int, 1, 3),
    "factor_volumen": (float, 2, 50),
    "min_exceso_volumen": (int, 50, 10_000_000),
}
CLAVES_FUENTE = {
    "tipo", "consulta", "secreto_env", "indice", "campo_tiempo", "filtro", "plantilla", "campos", "zona", "con_ja4",
    *(o for t in TIPOS_FUENTE.values() for o in t.opciones),
}  # fmt: skip
MAX_ACTORES = 100
# trozos que llevan los User-Agent de cualquier navegador: solos no identifican a nadie
_NAVEGADORES = (
    "mozilla/ (windows nt ; win; x) applewebkit/ (khtml, like gecko) chrome/ safari/ edg/ version/ mobile/ "
    "(macintosh; intel mac os x ) (x; linux x_) (iphone; cpu iphone os like mac os x) (linux; android ; k) "
    "gecko/ firefox/ opr/"
)


def _sin_versiones(texto: str) -> str:
    return re.sub(r"[0-9.]+", "", texto.lower())


def valida_actor(d: Any) -> dict[str, Any]:
    """Un actor conocido: una red (``asn``), un trozo de User-Agent (``ua``) o las dos cosas a la vez."""

    def mal(claro: str) -> ConfigError:
        return ConfigError(f"actores_conocidos: {claro}", claro=claro)

    d = _claves("actores_conocidos", d, {"asn", "ua", "nota", "caduca"})
    asn, ua, nota, caduca = d.get("asn", 0), d.get("ua", ""), d.get("nota"), d.get("caduca")
    if type(asn) is not int or not 0 <= asn < 2**32:
        raise mal("El ASN tiene que ser un número.")
    if not isinstance(ua, str) or len(ua) > 200 or not ua.isprintable():
        raise mal("El texto del User-Agent no es válido.")
    ua = ua.strip()
    if not asn and not ua:
        raise mal("Indica la red (ASN), el User-Agent o las dos cosas.")
    if ua and len(ua) < 4:
        raise mal("El texto del User-Agent es demasiado corto para identificar a nadie.")
    if ua and not asn and _sin_versiones(ua) in _NAVEGADORES:
        raise mal("Ese texto lo lleva cualquier navegador: añade la red (ASN) o sé más concreto.")
    if not isinstance(nota, str) or not nota.strip() or len(nota) > 200:
        raise mal("Escribe quién es, en menos de 200 caracteres.")
    if caduca is not None and caduca != "":
        try:
            dia = caduca if type(caduca) is date else date.fromisoformat(str(caduca))
            siguiente = dia + timedelta(days=1)
        except (ValueError, OverflowError) as e:
            raise mal("La fecha de caducidad se escribe como 2027-01-31.") from e
        caduca = int(datetime(siguiente.year, siguiente.month, siguiente.day, tzinfo=UTC).timestamp())
    return {"asn": asn, "ua": ua, "nota": nota.strip(), "caduca": caduca or None}


def _si_o_no(donde: str, v: Any) -> bool:
    if not isinstance(v, bool):
        raise ConfigError(f"{donde}: debe ser true o false", claro="Algún permiso no es ni sí ni no.")
    return v


_MUESTRA: dict[str, str | int] = {
    "ja4": "t13d1516h2_8daaf6152771_b186095e22b6", "asn": 64500, "ua": "Chrome/", "metodo": "GET", "ruta": "/x",
}  # fmt: skip
assert JA4.fullmatch(str(_MUESTRA["ja4"]))  # noqa: S101


def _prueba_regla(donde: str, waf: str, admitidas: tuple[str, ...], opciones: dict[str, Any]) -> None:
    """Si con esta configuración no se puede escribir una regla, se sabe ahora y no en mitad de un ataque."""
    try:
        compila(Regla.de({k: _MUESTRA[k] for k in admitidas}), waf, opciones=opciones)
    except (ValueError, TypeError, KeyError, AttributeError) as e:
        claro = "Con esas opciones no se puede escribir una regla para ese WAF."
        raise ConfigError(f"{donde}: no se puede compilar una regla de prueba", claro=claro) from e


def _servicio(nombre: str, d: Any) -> Servicio:
    q = f"servicios.{nombre}"
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", nombre):
        claro = "El identificador del servicio no es válido: usa minúsculas, números y guiones."
        raise ConfigError(f"{q}: usa minúsculas, números y guiones", claro=claro)
    d = _claves(q, d, {
        "waf", "fuente", "rutas", "rutas_sensibles", "tokens_ua", "condiciones", "excepciones", "ajustes",
        "opciones_waf", "ventana_minutos", "retraso_minutos", "dias_base", "zona", "dominio", "min_dias_base",
        "max_eventos", "permite_aplicar", "doble_aprobacion", "permite_afectar_visitantes", "permite_bloqueo",
        "actores_conocidos",
    })  # fmt: skip
    waf = d.get("waf")
    if waf not in CONDICIONES:
        claro = "Elige un WAF: Cloudflare, AWS WAF, Azure Front Door, Akamai o F5 Distributed Cloud."
        raise ConfigError(f"{q}.waf: opciones: {', '.join(CONDICIONES)}", claro=claro)
    fuente = _claves(f"{q}.fuente", d.get("fuente"), CLAVES_FUENTE)
    defecto = "cloudflare_analytics" if fuente.get("tipo") == "cloudflare" else "normalizado"
    plantilla = fuente.get("plantilla", defecto)
    if plantilla not in PLANTILLAS:
        claro = "El formato de los campos del log no es válido."
        raise ConfigError(f"{q}.fuente.plantilla: opciones: {', '.join(PLANTILLAS)}", claro=claro)
    propios = _claves(f"{q}.fuente.campos", fuente.get("campos", {}), set(PLANTILLAS["normalizado"]))
    if not all(isinstance(v, str) and v for v in propios.values()):
        claro = "Los nombres de los campos del log deben ser textos."
        raise ConfigError(f"{q}.fuente.campos: cada campo debe ser un texto", claro=claro)
    sensibles = _textos(f"{q}.rutas_sensibles", d.get("rutas_sensibles", []), RUTA)
    rutas = tuple(dict.fromkeys((*_textos(f"{q}.rutas", d.get("rutas", []), RUTA), *sensibles)))
    if "/" in rutas:
        claro = "La ruta «/» coincide con todo: pon rutas concretas."
        raise ConfigError(f"{q}.rutas: '/' casa con todo, pon prefijos concretos", claro=claro)
    admitidas = tuple(d.get("condiciones", CONDICIONES[waf]))
    if not admitidas or not set(admitidas) <= set(CONDICIONES[waf]):
        claro = "Ese WAF no admite alguna de las condiciones pedidas para la regla."
        raise ConfigError(f"{q}.condiciones: para {waf} solo valen {', '.join(CONDICIONES[waf])}", claro=claro)
    aj = _claves(f"{q}.ajustes", d.get("ajustes", {}), {f.name for f in fields(Ajustes)})
    try:
        excepciones = tuple(Regla.de(_claves(f"{q}.excepciones", e, set(CAMPOS))) for e in d.get("excepciones", []))
    except ValueError as e:
        raise ConfigError(f"{q}.excepciones: {e}", claro="Alguna excepción no es válida.") from e
    tokens = _textos(f"{q}.tokens_ua", d.get("tokens_ua", []), TOKEN_UA)
    # una excepción con un token o una ruta que no se registran no protegería nada
    extra_ua = [str(r.dic()["ua"]) for r in excepciones if "ua" in r.dic()]
    extra_ruta = [str(r.dic()["ruta"]) for r in excepciones if "ruta" in r.dic()]
    zona = d.get("zona", "")
    if zona and not (isinstance(zona, str) and ZONA.fullmatch(zona)):
        claro = "El dominio de Cloudflare elegido no es válido: vuelve a buscarlo y elígelo de la lista."
        raise ConfigError(f"{q}.zona: debe ser el identificador de 32 caracteres del dominio", claro=claro)
    if fuente.get("tipo") == "cloudflare":
        fuente = {"zona": zona, "con_ja4": "ja4" in admitidas, **fuente}
        if not zona:
            claro = "Falta elegir el dominio en Cloudflare."
            raise ConfigError(f"{q}.zona: la fuente cloudflare necesita el identificador del dominio", claro=claro)
    ventana = _numero(f"{q}.ventana_minutos", d.get("ventana_minutos", 10), int, 1, 1_440)
    if 1_440 % ventana:
        claro = "La ventana debe dividir el día en partes iguales: 10, 15, 30 o 60 minutos, por ejemplo."
        raise ConfigError(f"{q}.ventana_minutos: debe dividir el día en partes iguales (10, 15, 60...)", claro=claro)
    dias = _numero(f"{q}.dias_base", d.get("dias_base", 7), int, 1, 60)
    opciones = valida_opciones(str(waf), d.get("opciones_waf", {}))
    permisos: dict[str, Any] = {}
    for k in ("permite_aplicar", "doble_aprobacion", "permite_afectar_visitantes", "permite_bloqueo"):
        if k in d:
            permisos[k] = _si_o_no(f"{q}.{k}", d[k])
    if accion_de(str(waf), opciones) in BLOQUEOS and not permisos.get("permite_bloqueo"):
        claro = "Para pedir una regla que bloquee, el servicio tiene que permitir el bloqueo de forma explícita."
        raise ConfigError(f"{q}.opciones_waf.accion: bloquear necesita permite_bloqueo = true", claro=claro)
    _prueba_regla(q, str(waf), admitidas, opciones)
    actores = d.get("actores_conocidos", [])
    if not isinstance(actores, list) or len(actores) > MAX_ACTORES:
        claro = f"Los actores conocidos son una lista de {MAX_ACTORES} como mucho."
        raise ConfigError(f"{q}.actores_conocidos: {claro}", claro=claro)
    return Servicio(
        nombre=nombre, waf=waf, fuente=fuente, campos={**PLANTILLAS[plantilla], **propios},
        rutas=tuple(dict.fromkeys((*rutas, *extra_ruta))), sensibles=sensibles,
        tokens_ua=tuple(dict.fromkeys((*tokens, *extra_ua))), admitidas=admitidas, excepciones=excepciones,
        ajustes=Ajustes(**{k: _numero(f"{q}.ajustes.{k}", v, *LIMITES_AJUSTES[k]) for k, v in aj.items()}),
        opciones_waf=opciones,
        actores=tuple(valida_actor(a) for a in actores),
        **permisos,
        zona=zona,
        dominio=str(d.get("dominio", ""))[:253],
        ventana_minutos=ventana, dias_base=dias,
        retraso_minutos=_numero(f"{q}.retraso_minutos", d.get("retraso_minutos", 5), int, 0, 1_440),
        min_dias_base=_numero(f"{q}.min_dias_base", d.get("min_dias_base", dias * 6 / 7), float, 0, dias),
        max_eventos=_numero(f"{q}.max_eventos", d.get("max_eventos", 500_000), int, 1_000, 10_000_000),
    )  # fmt: skip


def interpreta(d: Any) -> Config:
    d = _claves(
        "configuración",
        d,
        {
            "modo",
            "base_datos",
            "caducidad_horas",
            "silencio_horas",
            "servicios",
            "llm",
            "avisos",
            "cloudflare",
            "retencion_dias",
            "red",
            "inactividad_minutos",
            "recordatorio_horas",
            "plazo_servicio_segundos",
            "trabajadores",
            "auditoria",
        },
    )
    red = _claves("red", d.get("red", {}), {"permitidos", "usar_proxy"})
    permitidos = red.get("permitidos", [])
    if not isinstance(permitidos, list) or not all(isinstance(x, str) and x for x in permitidos):
        raise ConfigError("red.permitidos: se esperaba una lista de nombres, direcciones o redes")
    modo = d.get("modo", "local")
    if modo not in ("local", "soc"):
        raise ConfigError("modo: opciones: local, soc")
    servicios = d.get("servicios", {})
    if modo == "soc" and servicios:
        raise ConfigError("en modo soc los servicios se dan de alta en la base de datos, no en [servicios]")
    if modo == "local" and (not isinstance(servicios, dict) or not servicios):
        raise ConfigError("hace falta al menos un servicio: [servicios.nombre]")
    llm = d.get("llm")
    if llm is not None:
        modelo = {"tipo", "modelo", "url", "secreto_env", "ca", "permitir_http", "espera", "esfuerzo"}
        _claves("llm", llm, modelo | {"debate", "juez"})
        if "juez" in llm:
            _claves("llm.juez", llm["juez"], modelo)
    cf = _claves("cloudflare", d.get("cloudflare", {}), {"secreto_env", "permitir_aplicar", "url"})
    avisos = d.get("avisos", [])
    if not isinstance(avisos, list):
        raise ConfigError("avisos: se esperaba [[avisos]]")
    for a in avisos:
        _claves("avisos", a, {"tipo", "url_env", "firma_env", "ca", "permitir_http"})
    auditoria = _claves(
        "auditoria", d.get("auditoria", {}), {"syslog", "webhook_env", "firma_env", "ca", "permitir_http"}
    )
    syslog = auditoria.get("syslog")
    if syslog is not None and not (
        isinstance(syslog, str) and re.fullmatch(r"(udp|tcp)://[A-Za-z0-9.-]{1,253}:[0-9]{1,5}", syslog)
    ):
        raise ConfigError("auditoria.syslog: udp://servidor:puerto o tcp://servidor:puerto")
    return Config(
        base_datos=str(d.get("base_datos", "centinela.db")),
        caducidad_horas=_numero("caducidad_horas", d.get("caducidad_horas", 24), int, 1, 720),
        silencio_horas=_numero("silencio_horas", d.get("silencio_horas", 6), int, 0, 720),
        servicios={n: _servicio(n, s) for n, s in servicios.items()}, llm=llm, avisos=avisos, cloudflare=cf,
        soc=modo == "soc",
        retencion_dias=_numero("retencion_dias", d.get("retencion_dias", 400), int, 30, 3_650),
        red=Red(tuple(permitidos)),
        usar_proxy=_si_o_no("red.usar_proxy", red.get("usar_proxy", False)),
        inactividad_minutos=_numero("inactividad_minutos", d.get("inactividad_minutos", 60), int, 5, 720),
        recordatorio_horas=_numero("recordatorio_horas", d.get("recordatorio_horas", 4), int, 0, 168),
        plazo_servicio_segundos=_numero("plazo_servicio_segundos", d.get("plazo_servicio_segundos", 300), int, 10, 3600),
        trabajadores=_numero("trabajadores", d.get("trabajadores", 4), int, 1, 16),
        auditoria=auditoria,
    )  # fmt: skip


def lee_secretos(config: str | Path) -> dict[str, str]:
    """Las variables de entorno, más las del fichero ``secretos.env`` que deja el panel junto a la configuración."""
    fichero, valores = Path(config).with_name("secretos.env"), {}
    if fichero.exists():
        if fichero.stat().st_mode & 0o077:
            raise ConfigError(f"{fichero} lo puede leer cualquiera: chmod 600 {fichero}")
        for linea in fichero.read_text(encoding="utf-8").splitlines():
            if "=" in linea and not linea.startswith("#"):
                k, v = linea.split("=", 1)
                valores[k.strip()] = v.strip()
    return {**valores, **os.environ}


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
