"""El servidor del modo SOC: HTTP, TLS, lo que se exige a cada petición y el arranque.

Lo que se puede pedir está en ``api``; el trabajo de fondo, en ``vigia``.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any

from centinela.acceso import Acceso
from centinela.api import Api, Peticion, Respuesta, ip_de
from centinela.config import carga, lee_secretos
from centinela.errores import ConfigError
from centinela.inventario import Inventario, escribe_secreto
from centinela.vigia import Configuracion, Vigia

log = logging.getLogger("centinela")

GALLETA = "centinela_soc"
MAX_CUERPO = 200_000
MAX_DESCARTE = 2_000_000
MAX_CONEXIONES = 128  # cada una ocupa un hilo
PLAZO_PETICION = 20  # segundos para que llegue una petición entera, contando la espera entre dos
TODAS = ("0.0.0.0", "::")  # noqa: S104 - solo para reconocerlas
NOMBRE_HOST = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?)(:\d{1,5})?")
MARCADOR = (
    '<!doctype html><html lang="es"><meta charset="utf-8"><title>Centinela SOC</title>'
    '<style nonce="NONCE">body{font-family:system-ui,sans-serif;margin:2rem}</style>'
    "<h1>Centinela SOC</h1><p>La API está en marcha. Esta instalación no trae todavía la página.</p></html>"
)


def _escucha(texto: str) -> tuple[str, int]:
    host, sep, puerto = texto.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    if not sep or not host or not puerto.isdigit() or int(puerto) > 65_535:
        raise ConfigError("--escucha: usa dirección:puerto, por ejemplo 127.0.0.1:8765")
    return host, int(puerto)


def _es_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def comprueba_arranque(host: str, cert: str | None, clave: str | None, nombres: Sequence[str], proxy: bool) -> None:
    """Fuera de este equipo, las claves no viajan sin cifrar."""
    if bool(cert) != bool(clave):
        raise ConfigError("--cert y --clave van juntos")
    if not _es_local(host) and not cert and not proxy:
        raise ConfigError(
            f"{host} no es una dirección local: sin TLS, las claves y las sesiones viajarían en claro. "
            "Usa --cert y --clave, o --detras-de-proxy si el TLS lo pone un proxy inverso."
        )
    if host in TODAS and not nombres:
        raise ConfigError("al escuchar en todas las direcciones, indica con --nombre cómo se va a entrar")
    for n in nombres:
        if not NOMBRE_HOST.fullmatch(n.lower()):
            raise ConfigError("--nombre: pon solo el nombre, o nombre:puerto")


def _permitidos(host: str, puerto: int, nombres: Sequence[str]) -> frozenset[str]:
    propios = ["127.0.0.1", "localhost", "[::1]"]
    if host not in TODAS:
        propios.append(f"[{host}]" if ":" in host else host)
    fuera = {f"{n}:{puerto}" for n in propios}
    for n in (x.lower() for x in nombres):
        # con el puerto por defecto el navegador no lo manda
        fuera |= {n, f"{n}:{puerto}"}
    return frozenset(fuera)


def _pagina() -> str:
    fichero = resources.files("centinela").joinpath("soc.html")
    return fichero.read_text(encoding="utf-8") if fichero.is_file() else MARCADOR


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

    def _host_permitido(self) -> bool:
        """Evita que otra web llegue aquí haciendo que su dominio apunte a esta dirección."""
        cab = self.headers.get_all("Host") or []
        return len(cab) == 1 and cab[0].strip().lower() in self.server.permitidos

    def _token(self) -> str:
        for trozo in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = trozo.strip().partition("=")
            if k == GALLETA:
                return v[:200]
        return ""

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
            return self._error(403, "dirección no permitida")
        camino, _, consulta = self.path.partition("?")
        metodo = "GET" if self.command == "HEAD" else self.command
        if camino == "/" and metodo == "GET":
            return self._envia_pagina()
        api = self.server.api
        with api.cfg_viva.presta() as bd:
            ip = ip_de(self.headers.get_all("X-Forwarded-For") or [], self.client_address[0], self.server.proxy)
            p = Peticion(bd, ip, token=self._token(), fondo=self.headers.get("X-Centinela-Fondo") == "1")
            try:
                respuesta = self._cambio(p, camino, cuerpo) if metodo != "GET" else None
            except Exception as e:
                respuesta = api.error(e)
            self._responde(respuesta or api.atiende(metodo, camino, consulta, p))

    def _cambio(self, p: Peticion, camino: str, cuerpo: bytes) -> Respuesta | None:
        """Lo que se exige a toda petición que cambia algo. None si lo cumple y hay que seguir."""
        api = self.server.api
        ruta = api.busca(self.command, camino)
        if (ruta is None or ruta[0] != "publica") and not api.usuario_de(p):
            return Respuesta({"error": "hay que iniciar sesión"}, 401)
        # la cabecera propia obliga a una petición previa que otra web no puede superar
        if self.headers.get("X-Centinela") != "1":
            return Respuesta({"error": "falta la cabecera X-Centinela"}, 403)
        if self.command != "POST":
            return Respuesta({"error": "método no admitido"}, 405)
        if self.headers.get_content_type() != "application/json":
            return Respuesta({"error": "se esperaba application/json"}, 415)
        try:
            datos = json.loads(cuerpo, parse_constant=_no_es_json)
            if not isinstance(datos, dict):
                raise ValueError
            json.dumps(datos, ensure_ascii=False).encode()  # descarta sustitutos sueltos
        except (ValueError, RecursionError):
            return Respuesta({"error": "petición ilegible: se esperaba un objeto JSON"}, 400)
        p.cuerpo = datos
        return None

    def _responde(self, r: Respuesta) -> None:
        cab = {}
        if r.galleta is not None:
            galleta = f"{GALLETA}={r.galleta}; HttpOnly; SameSite=Strict; Path=/"
            galleta += "; Secure" if self.server.segura else ""
            cab["Set-Cookie"] = galleta + ("" if r.galleta else "; Max-Age=0")
        self._envia(r.codigo, json.dumps(r.datos, ensure_ascii=False), cab=cab)

    def _envia_pagina(self) -> None:
        nonce = secrets.token_urlsafe(16)
        csp = (
            f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; connect-src 'self'; "
            "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        self._envia(200, self.server.pagina.replace("NONCE", nonce), "text/html", {"Content-Security-Policy": csp})

    def do_GET(self) -> None:
        self._atiende()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = do_GET

    def log_message(self, *a: Any) -> None: ...


def _no_es_json(valor: str) -> Any:
    raise ValueError(valor)


class Servidor(ThreadingHTTPServer):
    # un cliente que manda la petición a cuentagotas no puede impedir la parada
    daemon_threads = True
    request_queue_size = 128  # la cola de conexiones por aceptar: la de fábrica es de 5
    parando = False

    def __init__(
        self,
        direccion: tuple[str, int],
        api: Api,
        *,
        nombres: Sequence[str] = (),
        proxy: bool = False,
        tls: ssl.SSLContext | None = None,
    ):
        if ":" in direccion[0]:
            self.address_family = socket.AF_INET6
        self._huecos = threading.BoundedSemaphore(MAX_CONEXIONES)
        self._plazos: dict[int, tuple[int, float]] = {}  # hilo -> (descriptor, hasta cuándo)
        self._guarda_plazos = threading.Lock()
        super().__init__(direccion, Manejador)
        self.api, self.proxy, self.tls = api, proxy, tls
        self.segura = proxy or tls is not None
        self.permitidos = _permitidos(direccion[0], self.server_address[1], nombres)
        self.pagina = _pagina()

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

    def finish_request(self, request: Any, client_address: Any) -> None:
        if self.tls is None:
            return super().finish_request(request, client_address)
        # el saludo TLS va en el hilo de la petición: un cliente lento no para a los demás
        request.settimeout(Manejador.timeout)
        self.plazo(request.fileno(), PLAZO_PETICION)
        with self.tls.wrap_socket(request, server_side=True) as cifrado:
            super().finish_request(cifrado, client_address)

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.debug("conexión cortada: %s", type(sys.exc_info()[1]).__name__)


def _contexto(cert: str, clave: str) -> ssl.SSLContext:
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        contexto.load_cert_chain(cert, clave)
    except (OSError, ValueError) as e:
        raise ConfigError(f"no se puede cargar el certificado o su clave: {e}") from e
    return contexto


class Soc:
    """El servidor, su vigía y, en la demo, la cuenta simulada."""

    def __init__(
        self,
        ruta: Path,
        direccion: tuple[str, int],
        *,
        nombres: Sequence[str] = (),
        proxy: bool = False,
        tls: ssl.SSLContext | None = None,
        cuenta: Any = None,
    ):
        base = carga(ruta, lee_secretos(ruta))
        if not base.soc:
            raise ConfigError('el servidor es del modo SOC: pon modo = "soc" en la configuración')
        self.cuenta = cuenta
        configuracion = Configuracion(ruta, base)
        configuracion.abre().cierra()  # crea o migra la base antes de atender a nadie
        self.vigia = Vigia(configuracion, hasta_demo=cuenta.ataque if cuenta else None)
        self.api = Api(configuracion, self.vigia, url_demo=cuenta.url if cuenta else "")
        try:
            self.http = Servidor(direccion, self.api, nombres=nombres, proxy=proxy, tls=tls)
        except OSError as e:
            raise ConfigError(f"no se puede escuchar en {direccion[0]}:{direccion[1]}: {e.strerror}") from e
        self._hilo = threading.Thread(target=self.http.serve_forever, name="web", daemon=True)

    def arranca(self) -> None:
        self.vigia.arranca()
        self._hilo.start()

    def para(self) -> None:
        self.http.parando = True
        if self._hilo.is_alive():
            self.http.shutdown()
            self._hilo.join(30)
        self.api.espera_decisiones()
        self.http.server_close()
        self.vigia.para()
        self.api.cfg_viva.cierra()
        if self.cuenta:
            self.cuenta.cierra()


def prepara_demo(carpeta: Path, **cuenta: Any) -> tuple[Path, Any, dict[str, str]]:
    """Dos clientes sobre la cuenta simulada. Devuelve la configuración, la cuenta y las claves generadas."""
    from centinela.cuenta_demo import TOKEN, CuentaDemo
    from centinela.simulador import RUTAS, SENSIBLES

    c = CuentaDemo(**cuenta)
    ruta = carpeta / "centinela.toml"
    ruta.write_text(
        f'modo = "soc"\nbase_datos = {json.dumps(str(carpeta / "centinela.db"))}\n\n[cloudflare]\n'
        f'url = "{c.url}"\nsecreto_env = "CENT_DEMO_GLOBAL"\npermitir_aplicar = true\n'
        '\n[red]\npermitidos = ["127.0.0.1"]\n',  # la cuenta simulada es local
        encoding="utf-8",
    )
    base = carga(ruta, {})
    configuracion = Configuracion(ruta, base)
    bd = configuracion.abre()
    try:
        inv = Inventario(bd)
        inv.alta_cliente("acme", "ACME", contacto="soc@acme.example")
        inv.alta_cliente("globex", "Globex", contacto="soc@globex.example")
        for cliente in ("acme", "globex"):
            nombre = inv.alta_conexion(cliente, "cf", "cloudflare", {"url": c.url, "pausa": 0})
            escribe_secreto(configuracion.secretos, nombre, TOKEN)
        comun = {"conexion": "cf", "rutas": RUTAS, "rutas_sensibles": SENSIBLES}
        inv.alta_servicio("acme", "tienda", {
            **comun, "dominio": "tienda.example", "waf": "cloudflare", "zona": "a" * 32,
            "opciones_waf": {"accion": "log"}, "permite_aplicar": True,
        })  # fmt: skip
        sin_ja4 = ["asn", "ua", "metodo", "ruta"]
        inv.alta_servicio("acme", "clientes", {
            **comun, "dominio": "clientes.example", "waf": "cloudflare", "zona": "c" * 32, "condiciones": sin_ja4,
            "opciones_waf": {"accion": "managed_challenge"},  # sin modo de registro en ese plan
        })  # fmt: skip
        inv.alta_servicio("globex", "blog", {
            **comun, "dominio": "blog.example", "waf": "aws", "zona": "b" * 32, "fuente": {"con_ja4": False},
        })  # fmt: skip
        claves = {n: secrets.token_urlsafe(15) for n in ("admin", "ana", "lucia")}
        acceso = Acceso(bd)
        acceso.alta_usuario("admin", claves["admin"], "admin")
        acceso.alta_usuario("ana", claves["ana"], "analista", ["acme"])
        acceso.alta_usuario("lucia", claves["lucia"], "lectura", ["globex"])
    finally:
        bd.cierra()
    return ruta, c, claves


def _anuncia(url: str, claves: dict[str, str]) -> None:
    print(f"\nCentinela SOC{' (demo, datos simulados)' if claves else ''}:\n\n  {url}\n", flush=True)
    papeles = {"admin": "administrador", "ana": "analista de acme", "lucia": "solo lectura de globex"}
    for nombre, clave in claves.items():
        print(f"  {nombre:6} {clave}   ({papeles[nombre]})")
    if claves:
        print("\nLas claves solo se muestran ahora. La primera carga del histórico tarda unos segundos.")
    print("\nCtrl+C para parar.\n", flush=True)


def _espera_fin() -> None:
    para = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: para.set())
    # con plazo: una espera sin él puede no despertar cuando la señal la recibe otro hilo
    while not para.wait(1):
        pass


def sirve(
    ruta: Path,
    escucha: str,
    *,
    cert: str | None = None,
    clave: str | None = None,
    nombres: Sequence[str] = (),
    detras_de_proxy: bool = False,
    demo: bool = False,
) -> int:
    host, puerto = _escucha(escucha)
    comprueba_arranque(host, cert, clave, nombres, detras_de_proxy)
    tls = _contexto(cert, clave) if cert and clave else None
    with tempfile.TemporaryDirectory() as d:
        cuenta = None
        claves: dict[str, str] = {}
        if demo:
            ruta, cuenta, claves = prepara_demo(Path(d))
        try:
            soc = Soc(ruta, (host, puerto), nombres=nombres, proxy=detras_de_proxy, tls=tls, cuenta=cuenta)
        except BaseException:
            if cuenta:
                cuenta.cierra()
            raise
        visible = nombres[0] if nombres else f"[{host}]" if ":" in host else host
        _anuncia(f"{'https' if tls else 'http'}://{visible}:{soc.http.server_address[1]}/", claves)
        soc.arranca()
        try:
            _espera_fin()
        finally:
            soc.para()
    log.info("parada ordenada")
    return 0
