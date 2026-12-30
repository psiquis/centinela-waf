"""Cliente HTTP mínimo sobre la biblioteca estándar.

No sigue redirecciones (se llevarían la credencial a otro servidor), valida siempre el
certificado y no escribe nunca cabeceras ni cuerpos en los errores. No conecta nunca con
direcciones de enlace local ni con los metadatos de la nube y, si se le pasa una ``Red``,
tampoco con direcciones internas que no estén permitidas. No usa los proxies del entorno
salvo que se pida.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from centinela.errores import ConfigError, ServicioExternoError

log = logging.getLogger("centinela")

REINTENTABLES = {429, 502, 503, 504}
LOCALES = {"localhost", "127.0.0.1", "::1"}
MAX_RESPUESTA = 64 * 2**20  # una respuesta JSON entera
MAX_LINEA = 4 * 2**20
MAX_FLUJO = 4 * 2**30  # una respuesta por líneas, sumada
# nombres y direcciones de los servicios de metadatos de las nubes, además de todo el enlace local
_METADATOS_NOMBRES = {"metadata", "metadata.google.internal"}
_METADATOS = {ipaddress.ip_address(x) for x in ("fd00:ec2::254", "100.100.100.200", "192.0.0.192", "168.63.129.16")}
_proxy_del_entorno = False


def configura_proxy(usar: bool) -> None:
    """Lo decide la configuración (``[red] usar_proxy``); por defecto no se usa ninguno."""
    global _proxy_del_entorno
    _proxy_del_entorno = usar


def _usa_proxy() -> bool:
    return _proxy_del_entorno or os.environ.get("CENTINELA_USAR_PROXY") == "1"


@dataclass(frozen=True)
class Red:
    """Destinos internos a los que se puede conectar con direcciones que ha puesto un usuario de la web."""

    permitidos: tuple[str, ...] = ()  # nombres, direcciones o redes en notación CIDR

    def admite(self, host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        for x in self.permitidos:
            if x.lower() == host.lower():
                return True
            try:
                if ip in ipaddress.ip_network(x, strict=False):
                    return True
            except (ValueError, TypeError):
                continue
        return False


def _bloqueada(host: str, motivo: str) -> ServicioExternoError:
    claro = f"No se permite conectar con {host}: {motivo}."
    return ServicioExternoError(f"destino no permitido: {host}, {motivo}", claro=claro)


def direcciones(host: str, puerto: int, red: Red | None) -> list[tuple[Any, ...]]:
    """Las direcciones del nombre a las que se puede conectar. Falla si no queda ninguna."""
    if host.lower().rstrip(".") in _METADATOS_NOMBRES:
        raise _bloqueada(host, "es el servicio de metadatos de la nube")
    fuera = []
    for info in socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(str(info[4][0]).partition("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip in _METADATOS:
            raise _bloqueada(host, "es una dirección de enlace local o de metadatos de la nube")
        if red is None or ip.is_global or red.admite(host, ip):
            fuera.append(info)
    if not fuera:
        motivo = "es una dirección interna. Quien administra el servidor puede permitirla en [red] permitidos"
        raise _bloqueada(host, motivo)
    return fuera


def comprueba_destino(url: str, red: Red | None) -> None:
    """Para avisar al guardar. Lo que manda es la comprobación al conectar: el nombre puede cambiar."""
    p = urlsplit(url)
    try:
        direcciones(p.hostname or "", p.port or (443 if p.scheme == "https" else 80), red)
    except OSError:
        pass  # aún no resuelve: ya se verá al conectar


def _conecta(host: str, puerto: int, espera: float, red: Red | None) -> socket.socket:
    """Conecta con la dirección que se ha comprobado, sin volver a resolver el nombre."""
    ultimo: OSError = OSError(f"{host} no tiene direcciones")
    for familia, tipo, proto, _, destino in direcciones(host, puerto, red):
        s = socket.socket(familia, tipo, proto)
        try:
            s.settimeout(espera)
            s.connect(destino)
            return s
        except OSError as e:
            s.close()
            ultimo = e
    raise ultimo


class _Conexion(http.client.HTTPConnection):
    def __init__(self, *a: Any, red: Red | None = None, **k: Any):
        super().__init__(*a, **k)
        self.red = red

    def connect(self) -> None:
        self.sock = _conecta(self.host, self.port, self.timeout or 60, self.red)


class _ConexionTls(http.client.HTTPSConnection):
    def __init__(self, *a: Any, contexto: ssl.SSLContext, red: Red | None = None, **k: Any):
        super().__init__(*a, context=contexto, **k)
        self.red, self.contexto = red, contexto

    def connect(self) -> None:
        s = _conecta(self.host, self.port, self.timeout or 60, self.red)
        try:
            self.sock = self.contexto.wrap_socket(s, server_hostname=self.host)
        except BaseException:
            s.close()
            raise


class _Http(urllib.request.HTTPHandler):
    def __init__(self, red: Red | None):
        super().__init__()
        self.red = red

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(partial(_Conexion, red=self.red), req)


class _Https(urllib.request.HTTPSHandler):
    def __init__(self, contexto: ssl.SSLContext, red: Red | None):
        super().__init__(context=contexto)
        self.contexto, self.red = contexto, red

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(partial(_ConexionTls, contexto=self.contexto, red=self.red), req)


class _SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def valida_url(url: str, permitir_http: bool = False, *, consulta: bool = False) -> str:
    """``consulta`` admite «?...»: los ganchos de Teams y de muchos webhooks llevan ahí su firma."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        claro = "La dirección no es válida: debe empezar por https:// y llevar el nombre del servidor."
        raise ConfigError(f"URL no válida: {p.scheme}://{p.hostname or ''}", claro=claro)
    if p.username or p.password:
        claro = "No pongas usuario ni clave dentro de la dirección: van en sus propios campos."
        raise ConfigError("no pongas credenciales en la URL, usa variables de entorno", claro=claro)
    if "#" in url or ("?" in url and not consulta):
        claro = "La dirección no puede llevar «?» ni «#»."
        raise ConfigError(f"{p.hostname}: la URL no puede llevar ? ni #", claro=claro)
    if p.scheme == "http" and not permitir_http and p.hostname not in LOCALES:
        claro = f"{p.hostname}: solo se admite https. En una red de confianza, activa «Permitir conexión sin cifrar»."
        raise ConfigError(
            f"{p.hostname}: solo se admite https (o permitir_http = true en una red de confianza)", claro=claro
        )
    return url.rstrip("/")


def _una_linea(texto: object) -> str:
    """Para el registro: lo que venga de fuera no puede escribir líneas propias."""
    return "".join(c if c.isprintable() else " " for c in str(texto))[:300]


class Cliente:
    def __init__(
        self,
        url: str,
        cabeceras: Mapping[str, str] | Callable[[], Mapping[str, str]] | None = None,
        *,
        ca: str | None = None,
        permitir_http: bool = False,
        espera: float = 60,
        intentos: int = 3,
        pausa: float = 1.0,
        red: Red | None = None,
        nombre: str = "",
        rechazo: str = "",
    ):
        """``nombre`` y ``rechazo`` son para los mensajes: quién está al otro lado y qué decir si no
        acepta las credenciales."""
        self.url = valida_url(url, permitir_http)
        self.cabeceras = cabeceras or {}
        self.espera, self.intentos, self.pausa = espera, max(1, intentos), pausa
        self.red, self.rechazo = red, rechazo
        self.host = urlsplit(self.url).hostname or ""
        self.nombre = nombre or self.host
        contexto = ssl.create_default_context(cafile=ca)
        self.proxy = _usa_proxy()
        manejadores: list[Any] = [_SinRedireccion]
        if self.proxy:  # quien resuelve es el proxy: solo se puede comprobar el nombre antes
            manejadores.append(urllib.request.HTTPSHandler(context=contexto))
        else:
            manejadores += [urllib.request.ProxyHandler({}), _Http(red), _Https(contexto, red)]
        self._abre = urllib.request.build_opener(*manejadores).open

    def _en_claro(self, codigo: int) -> str:
        if codigo in (401, 403):
            texto = self.rechazo or "Revisa que las credenciales sean válidas y tengan permiso."
            return f"{self.nombre[:1].upper()}{self.nombre[1:]} rechaza las credenciales ({codigo}). {texto}"
        if codigo == 404:
            return f"{self.nombre[:1].upper()}{self.nombre[1:]} responde que la dirección no existe (404). Revísala."
        if codigo == 429:
            return f"{self.nombre[:1].upper()}{self.nombre[1:]} limita las peticiones (429). Vuelve a intentarlo en unos minutos."
        if codigo >= 500:
            return f"{self.nombre[:1].upper()}{self.nombre[1:]} tiene un error interno ({codigo})."
        return f"{self.nombre[:1].upper()}{self.nombre[1:]} no ha aceptado la petición ({codigo}). El detalle está en el registro del servidor."

    def _pide(self, metodo: str, ruta: str, cuerpo: Any, formulario: bytes | None, extra: Mapping[str, str]) -> Any:
        host = self.host
        for intento in range(1, self.intentos + 1):
            codigo = 0
            cab = dict(self.cabeceras() if callable(self.cabeceras) else self.cabeceras)
            datos = formulario
            if formulario is not None:
                cab["Content-Type"] = "application/x-www-form-urlencoded"
            elif cuerpo is not None:
                datos, cab["Content-Type"] = json.dumps(cuerpo, ensure_ascii=False).encode(), "application/json"
            pet = urllib.request.Request(  # noqa: S310 - esquema validado en el constructor
                self.url + ruta, data=datos, headers={**cab, **extra}, method=metodo
            )
            if self.proxy:
                comprueba_destino(self.url, self.red)
            try:
                return self._abre(pet, timeout=self.espera)
            except urllib.error.HTTPError as e:
                e.close()
                codigo = e.code
                fallo, reintenta = f"{host} ha respondido {e.code}", e.code in REINTENTABLES
                claro = self._en_claro(e.code)
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as e:
                fallo = f"no se puede conectar con {host}: {_una_linea(getattr(e, 'reason', e))}"
                claro = f"No se puede conectar con {self.nombre}. Revisa la dirección, la red y el certificado."
                reintenta = True
            if not reintenta or intento == self.intentos:
                log.debug("%s", fallo)
                raise ServicioExternoError(fallo, codigo, claro=claro)
            time.sleep(self.pausa * 2 ** (intento - 1))
        raise AssertionError("inalcanzable")

    def json(self, metodo: str, ruta: str, cuerpo: Any = None, *, cabeceras: Mapping[str, str] | None = None) -> Any:
        try:
            with self._pide(metodo, ruta, cuerpo, None, cabeceras or {}) as r:
                trozos, leido = [], 0
                limite = time.monotonic() + max(60.0, 3 * self.espera)
                while trozo := r.read1(65_536):
                    trozos.append(trozo)
                    leido += len(trozo)
                    if leido > MAX_RESPUESTA:
                        raise ServicioExternoError(f"respuesta demasiado grande de {self.host}")
                    if time.monotonic() > limite:
                        raise ServicioExternoError(f"{self.host} tarda demasiado en responder")
            texto = b"".join(trozos)
            return json.loads(texto) if texto.strip() else {}
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise ServicioExternoError(f"respuesta ilegible de {self.host}") from e

    def envia(self, ruta: str, cuerpo: Any, cabeceras: Mapping[str, str]) -> None:
        """POST del que solo interesa que haya ido bien. Slack y Teams no responden JSON."""
        self._pide("POST", ruta, cuerpo, None, cabeceras).close()

    def lineas(
        self, metodo: str, ruta: str, cuerpo: Any = None, *, formulario: bytes | None = None
    ) -> Iterator[dict[str, Any]]:
        """Objetos JSON separados por saltos de línea, sin cargar toda la respuesta en memoria."""
        try:
            with self._pide(metodo, ruta, cuerpo, formulario, {}) as r:
                total = 0
                while linea := r.readline(MAX_LINEA + 1):
                    total += len(linea)
                    if len(linea) > MAX_LINEA or total > MAX_FLUJO:
                        raise ServicioExternoError(f"respuesta demasiado grande de {self.host}")
                    if linea.strip():
                        yield json.loads(linea)
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise ServicioExternoError(f"respuesta cortada de {self.host}") from e
