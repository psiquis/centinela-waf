"""El servidor HTTP que comparten el panel y el modo SOC: lo que se exige antes de mirar qué se pide.

Plazo para que llegue una petición, tope de cuerpo y de conexiones, comprobación de la cabecera Host y
las cabeceras de seguridad. Lo que hace cada petición lo decide quien hereda de ``Manejador``.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

log = logging.getLogger("centinela")

MAX_CUERPO = 200_000
MAX_DESCARTE = 2_000_000
MAX_CONEXIONES = 128  # cada una ocupa un hilo
PLAZO_PETICION = 20  # segundos para que llegue una petición entera, contando la espera entre dos


def _no_es_json(valor: str) -> Any:
    raise ValueError(valor)


def lee_json(cuerpo: bytes) -> dict[str, Any] | None:
    """El objeto JSON que trae el cuerpo, o None si no es exactamente eso."""
    try:
        datos = json.loads(cuerpo, parse_constant=_no_es_json)
        if not isinstance(datos, dict):
            return None
        json.dumps(datos, ensure_ascii=False).encode()  # descarta sustitutos sueltos
    except (ValueError, RecursionError):
        return None
    return datos


class Manejador(BaseHTTPRequestHandler):
    server: Servidor
    server_version, sys_version = "Centinela", ""
    protocol_version = "HTTP/1.1"  # la página reutiliza la conexión
    timeout = 20

    def handle_one_request(self) -> None:
        # «timeout» es por lectura: una petición a cuentagotas necesita además un plazo total
        self.server.plazo(self.connection.fileno(), PLAZO_PETICION)
        try:
            super().handle_one_request()
        finally:
            self.server.sin_plazo()

    def _envia(
        self, codigo: int, cuerpo: str, tipo: str = "application/json", cab: dict[str, str] | None = None
    ) -> None:
        datos = cuerpo.encode("utf-8", "replace")
        self.send_response(codigo)
        for k, v in {
            "Content-Type": f"{tipo}; charset=utf-8", "Content-Length": str(len(datos)), "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            **({"Connection": "close"} if self.close_connection or self.server.parando else {}),
            **(cab or {}),
        }.items():  # fmt: skip
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(datos)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Las peticiones mal formadas tampoco reciben la página de error de la biblioteca."""
        self.close_connection = True
        self._envia(int(code), json.dumps({"error": "petición no válida"}))

    def _error(self, codigo: int, mensaje: str) -> None:
        self._envia(codigo, json.dumps({"error": mensaje}, ensure_ascii=False))

    def _envia_pagina(self, pagina: str) -> None:
        """La página con su política de contenido: solo se ejecuta lo que lleva el número de esta respuesta."""
        nonce = secrets.token_urlsafe(16)
        csp = (
            f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; connect-src 'self'; "
            "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        self._envia(200, pagina.replace("NONCE", nonce), "text/html", {"Content-Security-Policy": csp})

    def _galleta(self, nombre: str) -> str:
        for trozo in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = trozo.strip().partition("=")
            if k == nombre:
                return v[:200]
        return ""

    def _host_permitido(self) -> bool:
        """Evita que otra web llegue aquí haciendo que su dominio apunte a esta dirección."""
        cab = self.headers.get_all("Host") or []
        return len(cab) == 1 and cab[0].strip().lower() in self.server.permitidos

    def _rechaza_host(self) -> None:
        self._error(403, "dirección no permitida")

    def _lee_cuerpo(self) -> bytes | None:
        """El cuerpo, o None si no se puede aceptar. Se consume siempre: si no, la respuesta se puede perder."""
        largo = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or not (largo.isascii() and largo.isdigit()):
            self.close_connection = True  # no se sabe dónde acaba: lo que siga no es otra petición
            self._error(400, "petición ilegible")
            return None
        n = int(largo)
        if n <= MAX_CUERPO:
            cuerpo = self.rfile.read(n)
            self.close_connection |= len(cuerpo) < n
            return cuerpo
        self.close_connection = True
        quedan = min(n, MAX_DESCARTE)
        while quedan > 0 and (trozo := self.rfile.read(min(quedan, 65_536))):
            quedan -= len(trozo)
        self._error(413, "petición demasiado grande")
        return None

    def _atiende(self) -> None:
        cuerpo = self._lee_cuerpo()
        self.server.sin_plazo()  # ya ha llegado entera
        if cuerpo is None:
            return
        if not self._host_permitido():
            return self._rechaza_host()
        camino, _, consulta = self.path.partition("?")
        self.despacha("GET" if self.command == "HEAD" else self.command, camino, consulta, cuerpo)

    def despacha(self, metodo: str, camino: str, consulta: str, cuerpo: bytes) -> None:
        raise NotImplementedError

    def do_GET(self) -> None:
        self._atiende()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = do_GET

    def log_message(self, *a: Any) -> None: ...


class Servidor(ThreadingHTTPServer):
    # un cliente que manda la petición a cuentagotas no puede impedir la parada
    daemon_threads = True
    request_queue_size = 128  # la cola de conexiones por aceptar: la de fábrica es de 5
    parando = False
    permitidos: frozenset[str] = frozenset()  # valores admitidos en la cabecera Host

    def __init__(self, direccion: tuple[str, int], manejador: type[Manejador]):
        if ":" in direccion[0]:
            self.address_family = socket.AF_INET6
        self._huecos = threading.BoundedSemaphore(MAX_CONEXIONES)
        self._plazos: dict[int, tuple[int, float]] = {}  # hilo -> (descriptor, hasta cuándo)
        self._guarda_plazos = threading.Lock()
        super().__init__(direccion, manejador)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._huecos.acquire(blocking=False):  # mejor cortar que crear hilos sin fin
            log.warning("demasiadas conexiones a la vez: se rechaza una")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._huecos.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.sin_plazo()
            self._huecos.release()

    def plazo(self, descriptor: int, segundos: float) -> None:
        with self._guarda_plazos:
            self._plazos[threading.get_ident()] = descriptor, time.monotonic() + segundos

    def sin_plazo(self) -> None:
        with self._guarda_plazos:
            self._plazos.pop(threading.get_ident(), None)

    def service_actions(self) -> None:
        """Lo llama ``serve_forever`` cada medio segundo: corta las peticiones que se han pasado de plazo."""
        ahora = time.monotonic()
        with self._guarda_plazos:  # mientras está tomado, el hilo dueño no puede cerrar el descriptor
            for hilo, (descriptor, limite) in list(self._plazos.items()):
                if ahora < limite:
                    continue
                del self._plazos[hilo]
                try:
                    with socket.socket(fileno=os.dup(descriptor)) as s:
                        s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.debug("conexión cortada: %s", type(sys.exc_info()[1]).__name__)
