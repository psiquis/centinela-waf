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
from datetime import datetime
from typing import Any, Protocol
from urllib.parse import quote, urlencode

from centinela.cloudflare import API, Analiticas, Cloudflare
from centinela.errores import ConfigError, FuenteError, ServicioExternoError
from centinela.http import Cliente, Red

log = logging.getLogger("centinela")

# Nombres de los campos según el origen del log. Se pueden cambiar uno a uno en la configuración.
PLANTILLAS: dict[str, dict[str, str]] = {
    "normalizado": {
        "ip": "ip", "asn": "asn", "ja4": "ja4", "ua": "ua", "metodo": "metodo", "ruta": "ruta",
        "estado": "estado", "n": "n",
    },
    "cloudflare": {
        "ip": "ClientIP", "asn": "ClientASN", "ja4": "JA4", "ua": "ClientRequestUserAgent",
        "metodo": "ClientRequestMethod", "ruta": "ClientRequestPath", "estado": "EdgeResponseStatus", "n": "n",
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
    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        """Registros con ``desde <= tiempo < hasta``, en segundos UTC."""
        ...


class Fichero:
    """JSON por líneas, comprimido o no. Útil para pruebas y para lo que no tenga conector."""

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
                        yield reg
        except (OSError, EOFError) as e:
            raise FuenteError(f"no se puede leer {self.ruta}: {e}") from e


class Splunk:
    """API REST de búsqueda, con exportación en flujo."""

    def __init__(self, cfg: Mapping[str, Any], cliente: Cliente):
        self.http, self.consulta = cliente, str(cfg["consulta"]).strip()
        if not self.consulta.startswith(("search ", "|")):
            raise ConfigError("la consulta de Splunk debe empezar por 'search' o por '|'")

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        form = urlencode({
            "search": self.consulta, "earliest_time": desde, "latest_time": hasta,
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

    def __init__(self, cfg: Mapping[str, Any], cliente: Cliente):
        self.http, self.indice = cliente, str(cfg["indice"])
        self.tiempo, self.pagina = str(cfg.get("campo_tiempo", "@timestamp")), int(cfg.get("pagina", 5_000))
        self.filtro = cfg.get("filtro")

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
        if tipo not in ("splunk", "opensearch", "xsiam"):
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
            nombre={"splunk": "Splunk", "opensearch": "OpenSearch", "xsiam": "Cortex XSIAM"}[str(tipo)],
        )  # fmt: skip
        clases: dict[str, Callable[..., Fuente]] = {"splunk": Splunk, "opensearch": OpenSearch, "xsiam": Xsiam}
        return clases[str(tipo)](cfg, cliente)
    except KeyError as e:
        claro = _FALTA.get(str(e.args[0]), "A la conexión de los logs le falta algún dato.")
        raise ConfigError(f"a la fuente {tipo} le falta {e.args[0]}", claro=claro) from e
