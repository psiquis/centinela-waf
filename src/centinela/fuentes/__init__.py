"""Conectores de lectura. Cada uno entrega los registros de una ventana o falla: nunca a medias."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import re
import secrets
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol
from urllib.parse import quote, urlencode

from centinela.cloudflare import API, Analiticas, Cloudflare
from centinela.errores import ConfigError, FuenteError, ServicioExternoError
from centinela.http import Cliente, Red

log = logging.getLogger("centinela")

# Nombres de los campos según el origen del log. Se pueden cambiar uno a uno en la configuración.
# Lo que no está en una plantilla hay que rellenarlo a mano: ver «consultas.plantillas».
PLANTILLAS: dict[str, dict[str, str]] = {
    "normalizado": {
        "ip": "ip", "asn": "asn", "ja4": "ja4", "ua": "ua", "metodo": "metodo", "ruta": "ruta",
        "estado": "estado", "accion_waf": "accion_waf", "n": "n",
    },
    "cloudflare": {
        "ip": "ClientIP", "asn": "ClientASN", "ja4": "JA4", "ua": "ClientRequestUserAgent",
        "metodo": "ClientRequestMethod", "ruta": "ClientRequestPath", "estado": "EdgeResponseStatus",
        "accion_waf": "SecurityAction", "n": "n",
    },
    "akamai": {
        "ip": "cliIP", "ua": "UA", "metodo": "reqMethod", "ruta": "reqPath", "estado": "statusCode", "n": "n",
    },
    "aws_alb": {
        "ip": "client_ip", "ua": "user_agent", "metodo": "request_verb", "ruta": "request_url",
        "estado": "elb_status_code", "n": "n",
    },
    "cloudfront": {
        "ip": "c-ip", "ua": "cs(User-Agent)", "metodo": "cs-method", "ruta": "cs-uri-stem", "estado": "sc-status",
        "n": "n",
    },
    "azure_fd": {
        "ip": "properties.clientIp", "ua": "properties.userAgent", "metodo": "properties.httpMethod",
        "ruta": "properties.requestUri", "estado": "properties.httpStatusCode", "n": "n",
    },
    "f5_xc": {
        "ip": "src_ip", "asn": "as_number", "ja4": "ja4_tls_fingerprint", "ua": "user_agent",
        "metodo": "method", "ruta": "req_path", "estado": "rsp_code", "n": "n",
    },
}  # fmt: skip

PLANTILLAS["cloudflare_analytics"] = Analiticas.CAMPOS

_SELECTOR = re.compile(r"(.+)\[(\w+)=([^\]]+)\]")


def extrae(registro: Any, camino: str) -> Any:
    """Lee ``a.b.c`` y también ``cabeceras[name=User-Agent].value`` en listas de pares."""
    if isinstance(registro, Mapping) and camino in registro:
        valor = registro[camino]
    else:
        valor = registro
        for trozo in camino.split("."):
            sel = _SELECTOR.fullmatch(trozo)
            clave = sel[1] if sel else trozo
            if not isinstance(valor, Mapping):
                return None
            valor = valor.get(clave)
            if sel:
                if not isinstance(valor, list):
                    return None
                valor = next(
                    (x for x in valor if isinstance(x, Mapping) and str(x.get(sel[2])).lower() == sel[3].lower()), None
                )
    return valor[0] if isinstance(valor, list) and valor else valor


def renombra(registro: Mapping[str, Any], campos: Mapping[str, str]) -> dict[str, Any]:
    return {destino: extrae(registro, origen) for destino, origen in campos.items()}


class Fuente(Protocol):
    por_rangos: bool  # si sabe leer varias ventanas de una vez, con «lee_rango»

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        """Registros con ``desde <= tiempo < hasta``, en segundos UTC."""
        ...


class Fichero:
    """JSON por líneas, comprimido o no. Útil para pruebas y para lo que no tenga conector."""

    por_rangos = True

    def __init__(self, cfg: Mapping[str, Any]):
        self.ruta, self.tiempo = str(cfg["ruta"]), str(cfg.get("campo_tiempo", "tiempo"))

    @staticmethod
    def _segundos(v: Any) -> float:
        if isinstance(v, str) and not v.replace(".", "", 1).isdigit():
            t = datetime.fromisoformat(v)
            if t.tzinfo is None:
                raise ValueError("fecha sin zona horaria")
            return t.timestamp()
        s = float(v)
        while s > 1e11:  # milisegundos, microsegundos o nanosegundos
            s /= 1000
        return s

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        return (registro for _, registro in self.lee_rango(desde, hasta, 0))

    def lee_rango(self, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        try:
            abre: Any = gzip.open if self.ruta.endswith(".gz") else open
            with sys.stdin if self.ruta == "-" else abre(self.ruta, "rt", encoding="utf-8") as f:
                for i, linea in enumerate(f, 1):
                    if not linea.strip():
                        continue
                    try:
                        reg = json.loads(linea)
                        t = self._segundos(extrae(reg, self.tiempo))
                    except (ValueError, TypeError) as e:
                        raise FuenteError(f"{self.ruta}, línea {i}: {e}") from e
                    if desde <= t < hasta:
                        yield int(t), reg
        except (OSError, EOFError) as e:
            raise FuenteError(f"no se puede leer {self.ruta}: {e}") from e


def _momento(registro: Mapping[str, Any], campo: str) -> int:
    try:
        return int(Fichero._segundos(extrae(registro, campo)))
    except (ValueError, TypeError) as e:
        raise FuenteError(f"un resultado no trae un tiempo que se entienda en «{campo}»") from e


class Splunk:
    """API REST de búsqueda, con exportación en flujo."""

    def __init__(self, cfg: Mapping[str, Any], cliente: Cliente):
        self.http, self.consulta = cliente, str(cfg["consulta"]).strip()
        if not self.consulta.startswith(("search ", "|")):
            raise ConfigError("la consulta de Splunk debe empezar por 'search' o por '|'")
        # solo una consulta que agrupa por tiempo sirve para leer varias ventanas de una vez
        self.por_rangos = "{paso}" in self.consulta

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        return self._exporta(desde, hasta, hasta - desde)

    def lee_rango(self, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        for r in self._exporta(desde, hasta, paso):
            yield _momento(r, "_time"), r

    def _exporta(self, desde: int, hasta: int, paso: int) -> Iterator[dict[str, Any]]:
        form = urlencode({
            "search": self.consulta.replace("{paso}", str(paso)), "earliest_time": desde, "latest_time": hasta,
            "output_mode": "json", "preview": "false"}).encode()  # fmt: skip
        for linea in self.http.lineas("POST", "/services/search/v2/jobs/export", formulario=form):
            for m in linea.get("messages", ()):
                if m.get("type") in ("FATAL", "ERROR"):
                    log.error("Splunk: %s", " ".join(str(m.get("text", "error")).split())[:300])
                    claro = "Splunk no ha completado la búsqueda. El detalle está en el registro del servidor."
                    raise FuenteError("Splunk ha devuelto un error en la búsqueda", claro=claro)
            if "result" in linea and not linea.get("preview"):
                yield linea["result"]


class OpenSearch:
    """OpenSearch, Wazuh Indexer y Elasticsearch, con la API scroll que comparten."""

    por_rangos = True

    def __init__(self, cfg: Mapping[str, Any], cliente: Cliente):
        self.http, self.indice = cliente, str(cfg["indice"])
        self.tiempo, self.pagina = str(cfg.get("campo_tiempo", "@timestamp")), int(cfg.get("pagina", 5_000))
        self.filtro = cfg.get("filtro")

    def lee_rango(self, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        for r in self.lee(desde, hasta):
            yield _momento(r, self.tiempo), r

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        rango = {"range": {self.tiempo: {"gte": desde * 1000, "lt": hasta * 1000, "format": "epoch_millis"}}}
        cuerpo = {
            "size": self.pagina, "sort": ["_doc"],
            "query": {"bool": {"filter": [rango, *([self.filtro] if self.filtro else [])]}},
        }  # fmt: skip
        r = self.http.json("POST", f"/{quote(self.indice, safe=',*-_.')}/_search?scroll=2m", cuerpo)
        sid = r.get("_scroll_id")
        try:
            while True:
                if r.get("timed_out") or r.get("_shards", {}).get("failed"):
                    raise FuenteError("OpenSearch ha devuelto resultados parciales")
                hits = r.get("hits", {}).get("hits", [])
                if not hits:
                    return
                yield from (h["_source"] for h in hits)
                r = self.http.json("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": sid})
                sid = r.get("_scroll_id", sid)
        finally:
            if sid:
                try:
                    self.http.json("DELETE", "/_search/scroll", {"scroll_id": [sid]})
                except ServicioExternoError:
                    pass  # caduca solo a los dos minutos


class Xsiam:
    """Consultas XQL de Cortex XSIAM y XDR."""

    por_rangos = False

    def __init__(self, cfg: Mapping[str, Any], cliente: Cliente):
        self.http, self.consulta = cliente, str(cfg["consulta"])
        self.limite, self.pausa = float(cfg.get("espera_maxima", 300)), float(cfg.get("pausa", 3))

    def _llama(self, accion: str, datos: dict[str, Any]) -> Any:
        return self.http.json("POST", f"/public_api/v1/xql/{accion}", {"request_data": datos}).get("reply")

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        # el rango de XQL incluye el último milisegundo
        rango = {"from": desde * 1000, "to": hasta * 1000 - 1}
        qid = self._llama("start_xql_query", {"query": self.consulta, "timeframe": rango})
        if not isinstance(qid, str):
            raise FuenteError("XSIAM no ha aceptado la consulta")
        fin = time.monotonic() + self.limite
        while True:
            r = self._llama("get_query_results", {"query_id": qid, "pending_flag": True, "format": "json"})
            estado = r.get("status") if isinstance(r, dict) else None
            if estado == "SUCCESS":
                break
            if estado != "PENDING":
                raise FuenteError(f"XSIAM ha terminado la consulta con estado {estado}")
            if time.monotonic() > fin:
                raise FuenteError("XSIAM no ha terminado la consulta a tiempo")
            time.sleep(self.pausa)
        res = r.get("results") or {}
        esperados, vistos = int(r.get("number_of_results") or 0), 0
        if res.get("stream_id"):
            filas: Any = self.http.lineas(
                "POST", "/public_api/v1/xql/get_query_results_stream",
                {"request_data": {"stream_id": res["stream_id"], "is_gzip_compressed": False}},
            )  # fmt: skip
        else:
            filas = res.get("data") or []
        for fila in filas:
            vistos += 1
            yield fila
        if vistos < esperados:
            raise FuenteError(f"XSIAM anunciaba {esperados} resultados y han llegado {vistos}")


def _cabeceras_xsiam(cfg: Mapping[str, Any], clave: str) -> Any:
    ident = str(cfg["clave_id"])
    if cfg.get("tipo_clave", "estandar") == "estandar":
        return {"Authorization": clave, "x-xdr-auth-id": ident}

    def avanzada() -> dict[str, str]:
        nonce, ms = secrets.token_hex(32), str(int(time.time() * 1000))
        firma = hashlib.sha256(f"{clave}{nonce}{ms}".encode()).hexdigest()
        return {"Authorization": firma, "x-xdr-auth-id": ident, "x-xdr-nonce": nonce, "x-xdr-timestamp": ms}

    return avanzada


@dataclass(frozen=True)
class TipoFuente:
    """Lo que hay que saber de un origen de logs. De aquí salen las listas del resto del programa."""

    nombre: str
    opciones: frozenset[str]  # lo que se puede poner en una conexión de este tipo
    con_secreto: bool  # sin secreto no se puede usar
    resumen: str = ""
    donde: str = ""  # cómo conseguir la credencial


def _opciones(*nombres: str) -> frozenset[str]:
    return frozenset(nombres)


TIPOS_FUENTE: dict[str, TipoFuente] = {
    "cloudflare": TipoFuente(
        "Analíticas de Cloudflare", _opciones("url", "pausa"), True, "Sin SIEM. Datos muestreados, para probar",
        "Usa el mismo token que has puesto para Cloudflare.",
    ),
    "splunk": TipoFuente(
        "Splunk", _opciones("url", "ca", "permitir_http", "espera"), True, "API de búsqueda, puerto 8089",
        "Settings > Tokens. El usuario solo necesita leer el índice del WAF.",
    ),
    "opensearch": TipoFuente(
        "OpenSearch, Wazuh o Elastic", _opciones("url", "usuario", "ca", "permitir_http", "espera", "pagina"), False,
        "API de búsqueda, puerto 9200", "Un usuario con lectura sobre el índice del WAF.",
    ),
    "xsiam": TipoFuente(
        "Cortex XSIAM",
        _opciones("url", "clave_id", "tipo_clave", "ca", "permitir_http", "espera", "espera_maxima", "pausa"), True,
        "API de consultas XQL", "Settings > Configurations > API Keys. Necesitas la clave y su identificador.",
    ),
    "fichero": TipoFuente("Fichero", _opciones("ruta"), False),
}  # fmt: skip

_SIN_SECRETO = "Falta el secreto de la conexión."
_FALTA = {
    "consulta": "Falta la consulta al SIEM.",
    "indice": "Falta el índice.",
    "url": "Falta la dirección de la conexión.",
    "clave_id": "Falta el identificador de la clave.",
    "zona": "Falta elegir el dominio en Cloudflare.",
}


def crea_fuente(cfg: Mapping[str, Any], entorno: Mapping[str, str], red: Red | None = None) -> Fuente:
    tipo = cfg.get("tipo")
    try:
        if tipo == "fichero":
            return Fichero(cfg)
        if tipo == "cloudflare":
            token = entorno.get(str(cfg["secreto_env"]), "")
            if not token:
                raise ConfigError(f"falta la variable de entorno {cfg['secreto_env']}", claro=_SIN_SECRETO)
            api = Cloudflare(token, str(cfg.get("url", API)), pausa=float(cfg.get("pausa", 1.1)), red=red)
            return Analiticas(api, str(cfg["zona"]), bool(cfg.get("con_ja4")))
        if tipo not in TIPOS_FUENTE:
            raise ConfigError(f"fuente desconocida: {tipo}", claro="El origen de los logs no es válido.")
        cab: Any = {}
        if cfg.get("secreto_env"):
            secreto = entorno.get(str(cfg["secreto_env"]), "")
            if not secreto:
                raise ConfigError(f"falta la variable de entorno {cfg['secreto_env']}", claro=_SIN_SECRETO)
            if tipo == "xsiam":
                cab = _cabeceras_xsiam(cfg, secreto)
            elif tipo == "splunk":
                cab = {"Authorization": f"Bearer {secreto}"}
            elif cfg.get("usuario"):
                par = base64.b64encode(f"{cfg['usuario']}:{secreto}".encode()).decode()
                cab = {"Authorization": f"Basic {par}"}
            else:
                cab = {"Authorization": f"ApiKey {secreto}"}
        elif tipo != "opensearch":
            raise ConfigError(f"la fuente {tipo} necesita secreto_env", claro=_SIN_SECRETO)
        cliente = Cliente(
            str(cfg["url"]), cab, ca=cfg.get("ca"), permitir_http=bool(cfg.get("permitir_http")),
            espera=float(cfg.get("espera", 120)), red=red,
            nombre="OpenSearch" if tipo == "opensearch" else TIPOS_FUENTE[str(tipo)].nombre,
        )  # fmt: skip
        clases: dict[str, Callable[..., Fuente]] = {"splunk": Splunk, "opensearch": OpenSearch, "xsiam": Xsiam}
        return clases[str(tipo)](cfg, cliente)
    except KeyError as e:
        claro = _FALTA.get(str(e.args[0]), "A la conexión de los logs le falta algún dato.")
        raise ConfigError(f"a la fuente {tipo} le falta {e.args[0]}", claro=claro) from e
