"""Cliente HTTP mínimo sobre la biblioteca estándar.

No sigue redirecciones (se llevarían la credencial a otro servidor), valida siempre el
certificado y no escribe nunca cabeceras ni cuerpos en los errores.
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from typing import Any
from urllib.parse import urlsplit

from centinela.errores import ConfigError, ServicioExternoError

REINTENTABLES = {429, 502, 503, 504}
LOCALES = {"localhost", "127.0.0.1", "::1"}


class _SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def valida_url(url: str, permitir_http: bool = False) -> str:
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        claro = "La dirección no es válida: debe empezar por https:// y llevar el nombre del servidor."
        raise ConfigError(f"URL no válida: {p.scheme}://{p.hostname or ''}", claro=claro)
    if p.username or p.password:
        claro = "No pongas usuario ni clave dentro de la dirección: van en sus propios campos."
        raise ConfigError("no pongas credenciales en la URL, usa variables de entorno", claro=claro)
    if p.scheme == "http" and not permitir_http and p.hostname not in LOCALES:
        claro = f"{p.hostname}: solo se admite https. En una red de confianza, activa «Permitir conexión sin cifrar»."
        raise ConfigError(
            f"{p.hostname}: solo se admite https (o permitir_http = true en una red de confianza)", claro=claro
        )
    return url.rstrip("/")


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
    ):
        self.url = valida_url(url, permitir_http)
        self.cabeceras = cabeceras or {}
        self.espera, self.intentos, self.pausa = espera, max(1, intentos), pausa
        contexto = ssl.create_default_context(cafile=ca)
        self._abre = urllib.request.build_opener(_SinRedireccion, urllib.request.HTTPSHandler(context=contexto)).open

    def _pide(self, metodo: str, ruta: str, cuerpo: Any, formulario: bytes | None, extra: Mapping[str, str]) -> Any:
        host = urlsplit(self.url).hostname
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
            try:
                return self._abre(pet, timeout=self.espera)
            except urllib.error.HTTPError as e:
                e.close()
                codigo = e.code
                fallo, reintenta = f"{host} ha respondido {e.code}", e.code in REINTENTABLES
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                fallo, reintenta = f"no se puede conectar con {host}: {getattr(e, 'reason', e)}", True
            if not reintenta or intento == self.intentos:
                raise ServicioExternoError(fallo, codigo)
            time.sleep(self.pausa * 2 ** (intento - 1))
        raise AssertionError("inalcanzable")

    def json(self, metodo: str, ruta: str, cuerpo: Any = None, *, cabeceras: Mapping[str, str] | None = None) -> Any:
        try:
            with self._pide(metodo, ruta, cuerpo, None, cabeceras or {}) as r:
                texto = r.read()
            return json.loads(texto) if texto.strip() else {}
        except (OSError, ValueError) as e:
            raise ServicioExternoError(f"respuesta ilegible de {urlsplit(self.url).hostname}") from e

    def envia(self, ruta: str, cuerpo: Any, cabeceras: Mapping[str, str]) -> None:
        """POST del que solo interesa que haya ido bien. Slack y Teams no responden JSON."""
        self._pide("POST", ruta, cuerpo, None, cabeceras).close()

    def lineas(
        self, metodo: str, ruta: str, cuerpo: Any = None, *, formulario: bytes | None = None
    ) -> Iterator[dict[str, Any]]:
        """Objetos JSON separados por saltos de línea, sin cargar toda la respuesta en memoria."""
        try:
            with self._pide(metodo, ruta, cuerpo, formulario, {}) as r:
                for linea in r:
                    if linea.strip():
                        yield json.loads(linea)
        except (OSError, ValueError) as e:
            raise ServicioExternoError(f"respuesta cortada de {urlsplit(self.url).hostname}") from e
