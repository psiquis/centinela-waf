"""La API del modo SOC: qué se puede pedir, quién puede y qué se contesta.

Nada de lo que sale de aquí lleva secretos ni rutas del sistema.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import ssl
import threading
import time
import traceback
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import parse_qs, unquote

from centinela import montaje
from centinela.acceso import NOMBRE, ROLES, SESION, Acceso, Usuario
from centinela.almacen import APROBADA, CADUCADA, DIA, PENDIENTE, RECHAZADA, Almacen
from centinela.avisos import NOMBRES, crea_canales
from centinela.cloudflare import API, Cloudflare
from centinela.config import Config, Servicio
from centinela.errores import (
    CentinelaError,
    ConfigError,
    FuenteError,
    NoExisteError,
    PermisoError,
    ServicioExternoError,
    en_claro,
)
from centinela.http import valida_url
from centinela.inventario import CANALES, CON_SECRETO, IDENT, TIPOS, Inventario, escribe_secreto, nombre_secreto
from centinela.servicio import Centinela, clave_canal
from centinela.vigia import Configuracion, Vigia

log = logging.getLogger("centinela")

ID_PROPUESTA = re.compile(r"[0-9a-f]{8}")
NOMBRE_CA = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
MAX_MOTIVO, MAX_LISTA = 500, 500
ESTADOS = (PENDIENTE, APROBADA, RECHAZADA, CADUCADA)
# cambiar cualquiera de estos datos cambia a quién o cómo se entrega el secreto
DESTINO = ("url", "permitir_http", "ca", "usuario", "clave_id", "tipo_clave")
_NUMEROS = {
    "espera": ("La espera máxima por respuesta", 1, 600),
    "espera_maxima": ("La espera máxima por consulta", 1, 3600),
    "pausa": ("La pausa entre peticiones", 0, 60),
    "pagina": ("El número de resultados por página", 1, 10_000),
}
# cómo se llama en el formulario cada dato que llega; los nombres internos no salen en los mensajes
_CAMPOS = {
    "usuario": "El usuario", "clave": "La clave", "nombre": "El nombre", "contacto": "El contacto",
    "tipo": "El tipo de conexión", "motivo": "El motivo", "texto": "La nota", "actual": "La clave actual",
    "nueva": "La clave nueva", "rol": "El rol", "datos": "Los datos de la conexión", "secreto": "El secreto",
    "url": "La dirección", "firma": "La clave de firma", "activo": "La situación de alta o baja",
    "usar_llm": "El uso del modelo de IA", "avisos": "Los canales de aviso", "config": "La configuración",
    "clientes": "La lista de clientes", "desbloquear": "El desbloqueo", "permitir_http": "La conexión sin cifrar",
}  # fmt: skip
MAX_INTENTOS, VENTANA_INTENTOS = 10, 15 * 60
CREDENCIALES = "usuario o clave incorrectos"


class Rechazo(CentinelaError):
    """Una petición que no se atiende, con su código HTTP."""

    def __init__(self, codigo: int, mensaje: str):
        super().__init__(mensaje)
        self.codigo = codigo


class Intentos:
    """Límite de entradas fallidas por dirección, en memoria."""

    def __init__(self) -> None:
        self._por_ip: dict[str, list[float]] = {}
        self._cerrojo = threading.Lock()

    def reserva(self, ip: str) -> float:
        """Cuenta el intento antes de comprobarlo, para que no pasen muchos a la vez."""
        ahora = time.monotonic()
        with self._cerrojo:
            if len(self._por_ip) > 10_000:
                self._por_ip = {k: v for k, v in self._por_ip.items() if v[-1:] > [ahora - VENTANA_INTENTOS]}
            marcas = [t for t in self._por_ip.get(ip, []) if t > ahora - VENTANA_INTENTOS]
            if len(marcas) >= MAX_INTENTOS:
                raise Rechazo(429, "demasiados intentos fallidos: espera unos minutos")
            self._por_ip[ip] = [*marcas, ahora]
            return ahora

    def acierto(self, ip: str, marca: float) -> None:
        with self._cerrojo:
            if marca in self._por_ip.get(ip, []):
                self._por_ip[ip].remove(marca)


@dataclass
class Peticion:
    bd: Almacen
    ip: str
    partes: tuple[str, ...] = ()
    consulta: dict[str, str] = field(default_factory=dict)
    cuerpo: dict[str, Any] = field(default_factory=dict)
    token: str = ""
    quien: Usuario | None = None

    @property
    def usuario(self) -> Usuario:
        if self.quien is None:
            raise Rechazo(401, "hay que iniciar sesión")
        return self.quien


@dataclass
class Respuesta:
    datos: Any
    codigo: int = 200
    galleta: str | None = None  # «» la borra


# --- lectura de lo que llega -------------------------------------------------------


def _solo(cuerpo: Mapping[str, Any], *permitidas: str) -> None:
    if set(cuerpo) - set(permitidas):
        raise Rechazo(422, "Se han enviado datos que no se reconocen.")


def _texto(cuerpo: Mapping[str, Any], clave: str, maximo: int = 200, *, defecto: str | None = None) -> str:
    v = cuerpo.get(clave, defecto)
    if not isinstance(v, str) or len(v) > maximo:
        raise Rechazo(422, f"{_CAMPOS.get(clave, 'El dato')}: escribe un texto de como mucho {maximo} caracteres.")
    return v


def _opcional(cuerpo: Mapping[str, Any], clave: str, tipo: type) -> Any:
    v = cuerpo.get(clave)
    if v is not None and not isinstance(v, tipo):
        nombres = {bool: "verdadero o falso", str: "un texto", list: "una lista", dict: "un objeto"}
        raise Rechazo(422, f"{_CAMPOS.get(clave, 'El dato')}: se esperaba {nombres[tipo]}.")
    return v


def _ident(valor: Any, que: str) -> str:
    if not isinstance(valor, str) or not IDENT.fullmatch(valor):
        raise Rechazo(422, f"identificador de {que} no válido: usa minúsculas, números y guiones")
    return valor


def _ruta_ident(valor: str, patron: re.Pattern[str] = IDENT) -> str:
    """Lo que llega en la dirección se valida antes de usarlo; si no casa, es que no existe."""
    v = unquote(valor)
    if not patron.fullmatch(v):
        raise Rechazo(404, "no existe")
    return v


def _entero(consulta: Mapping[str, str], clave: str) -> int | None:
    if clave not in consulta:
        return None
    v = consulta[clave]
    if not v.isascii() or not v.isdigit() or len(v) > 12:
        filtros = {"prioridad": "El filtro de prioridad", "desde": "El filtro de fecha"}
        raise Rechazo(400, f"{filtros.get(clave, 'El filtro')} debe ser un número.")
    return int(v)


def _detalle_waf(waf: str) -> str:
    return str(montaje.WAFS.get(waf, {}).get("nombre", waf))


class Api:
    def __init__(self, configuracion: Configuracion, vigia: Vigia, *, url_demo: str = ""):
        self.cfg_viva, self.vigia, self.url_demo = configuracion, vigia, url_demo
        self.intentos = Intentos()
        self._decisiones = threading.Lock()  # dos analistas a la vez no crean dos reglas
        self.rutas: list[tuple[str, re.Pattern[str], str, Callable[[Peticion], Any]]] = []
        self._registra()

    def espera_decisiones(self, segundos: float = 30) -> None:
        """Al parar: una decisión a medias puede estar creando una regla en el WAF."""
        if self._decisiones.acquire(timeout=segundos):
            self._decisiones.release()

    def _registra(self) -> None:
        s, p = r"([^/]+)", r"/api/propuesta/([^/]+)"
        c = rf"/api/clientes/{s}"
        for metodo, patron, permiso, funcion in (
            ("POST", "/api/entrar", "publica", self.entrar),
            ("GET", "/api/salud", "publica", self.salud),
            ("POST", "/api/salir", "sesion", self.salir),
            ("GET", "/api/sesion", "sesion", self.sesion),
            ("POST", "/api/mi-clave", "sesion", self.mi_clave),
            ("GET", "/api/cola", "sesion", self.cola),
            ("GET", p, "sesion", self.propuesta),
            ("POST", f"{p}/decide", "sesion", self.decide),
            ("POST", f"{p}/asigna", "sesion", self.asigna),
            ("POST", f"{p}/nota", "sesion", self.nota),
            ("GET", "/api/clientes", "sesion", self.clientes),
            ("GET", "/api/auditoria", "sesion", self.auditoria),
            ("POST", "/api/clientes", "admin", self.alta_cliente),
            ("POST", c, "admin", self.cambia_cliente),
            ("GET", f"{c}/conexiones", "admin", self.conexiones),
            ("POST", f"{c}/conexiones", "admin", self.alta_conexion),
            ("POST", f"{c}/conexiones/{s}", "admin", self.cambia_conexion),
            ("POST", f"{c}/conexiones/{s}/prueba", "admin", self.prueba),
            ("POST", f"{c}/zonas", "admin", self.zonas),
            ("POST", f"{c}/servicios", "admin", self.alta_servicio),
            ("POST", f"{c}/servicios/{s}", "admin", self.cambia_servicio),
            ("GET", "/api/usuarios", "admin", self.usuarios),
            ("POST", "/api/usuarios", "admin", self.alta_usuario),
            ("POST", f"/api/usuarios/{s}", "admin", self.cambia_usuario),
        ):
            self.rutas.append((metodo, re.compile(patron), permiso, funcion))

    # --- despacho ------------------------------------------------------------------

    def busca(self, metodo: str, camino: str) -> tuple[str, Callable[[Peticion], Any], tuple[str, ...]] | None:
        for m, patron, permiso, funcion in self.rutas:
            if m == metodo and (casa := patron.fullmatch(camino)):
                return permiso, funcion, casa.groups()
        return None

    def atiende(self, metodo: str, camino: str, consulta: str, p: Peticion) -> Respuesta:
        ruta = self.busca(metodo, camino)
        publica = ruta is not None and ruta[0] == "publica"
        try:
            if not publica:
                p.quien = Acceso(p.bd).sesion(p.token) if p.token else None
                p.usuario  # noqa: B018 - sin sesión, 401 antes de decir si la ruta existe
            if ruta is None:
                raise Rechazo(404, "no existe")
            permiso, funcion, p.partes = ruta
            if permiso == "admin" and not p.usuario.puede("administrar"):
                raise Rechazo(403, "hace falta ser administrador")
            p.consulta = {k: v[-1] for k, v in parse_qs(consulta).items()}
            r = funcion(p)
            return r if isinstance(r, Respuesta) else Respuesta(r)
        except Exception as e:
            return self._error(e)

    def _error(self, e: Exception) -> Respuesta:
        if isinstance(e, CentinelaError):
            codigos = (
                (NoExisteError, 404),
                (PermisoError, 403),
                (FuenteError, 502),
                (ServicioExternoError, 502),
            )
            codigo = e.codigo if isinstance(e, Rechazo) else next((c for t, c in codigos if isinstance(e, t)), 422)
            return Respuesta({"error": self.limpia(en_claro(e))}, codigo)
        donde = "".join(traceback.format_tb(e.__traceback__))
        # sin el mensaje de la excepción: puede llevar dentro un secreto
        log.error("fallo inesperado en la API (%s)\n%s", type(e).__name__, donde)
        return Respuesta({"error": "error interno"}, 500)

    def limpia(self, texto: str) -> str:
        """Quita secretos y rutas propias de un mensaje antes de enseñarlo."""
        for nombre, valor in self.cfg_viva.secretos_leidos().items():
            if len(valor) >= 6 and nombre.startswith("CENT_"):
                texto = texto.replace(valor, "***")
        for carpeta in (self.cfg_viva.dir_ca, self.cfg_viva.dir_ca.parent):
            texto = texto.replace(f"{carpeta}{os.sep}", "")
        return texto[:500]

    def _lee(self, p: Peticion) -> tuple[Config, dict[str, str]]:
        try:
            return self.cfg_viva.lee(p.bd)
        except ConfigError as e:  # el mensaje puede llevar rutas del sistema
            log.error("%s", e)
            raise Rechazo(500, "la configuración del servidor no se puede leer: mira su registro") from e

    def _central(self, p: Peticion, **cambios: Any) -> Centinela:
        """Un Centinela para esta petición, sin modelo ni avisos: de eso se encarga el vigía."""
        cfg, entorno = self._lee(p)
        return Centinela(replace(cfg, llm=None, avisos=[], avisos_clientes={}, **cambios), entorno, almacen=p.bd)

    # --- sesión --------------------------------------------------------------------

    def entrar(self, p: Peticion) -> Respuesta:
        _solo(p.cuerpo, "usuario", "clave")
        nombre, clave = _texto(p.cuerpo, "usuario", 200), _texto(p.cuerpo, "clave", 2_000)
        marca = self.intentos.reserva(p.ip)
        acceso = Acceso(p.bd)
        token = acceso.entra(nombre, clave)
        if token is None:
            log.warning("inicio de sesión fallido desde %s", p.ip)
            raise Rechazo(401, CREDENCIALES)
        self.intentos.acierto(p.ip, marca)
        u = acceso.usuario(nombre)
        return Respuesta({"usuario": u.nombre, "rol": u.rol}, galleta=token)

    def salir(self, p: Peticion) -> Respuesta:
        Acceso(p.bd).sale(p.token)
        return Respuesta({"ok": True}, galleta="")

    def sesion(self, p: Peticion) -> Any:
        u = p.usuario
        visibles = u.clientes_visibles()
        clientes = [c for c in Inventario(p.bd).clientes() if visibles is None or c["id"] in visibles]
        return {
            "usuario": u.nombre, "rol": u.rol, "demo": bool(self.url_demo), "sesion_horas": SESION // 3600,
            "permisos": {"decidir": u.rol in ("admin", "analista"), "administrar": u.puede("administrar")},
            "clientes": [{k: c[k] for k in ("id", "nombre", "activo")} for c in clientes],
            "wafs": {k: {"nombre": v["nombre"], "directo": v["directo"]} for k, v in montaje.WAFS.items()},
            "tipos_conexion": {k: sorted(v) for k, v in TIPOS.items() if k != "fichero"},
            "tipos_aviso": list(CANALES), "roles": list(ROLES), "senales": NOMBRES,
        }  # fmt: skip

    def mi_clave(self, p: Peticion) -> Any:
        _solo(p.cuerpo, "actual", "nueva")
        actual, nueva = _texto(p.cuerpo, "actual", 2_000), _texto(p.cuerpo, "nueva", 2_000)
        nombre = p.usuario.nombre
        Acceso(p.bd, nombre).cambia_clave_propia(nombre, actual, nueva, p.token)
        return {"ok": True}

    # --- cola y propuestas ---------------------------------------------------------

    def _visible(self, u: Usuario, cliente: str) -> None:
        if not u.puede("ver", cliente):
            raise Rechazo(404, "no existe")

    def _filtro_clientes(self, p: Peticion) -> tuple[str, ...] | None:
        cliente = p.consulta.get("cliente")
        if not cliente:
            return p.usuario.clientes_visibles()
        self._visible(p.usuario, _ruta_ident(cliente))
        if cliente != "local":
            Inventario(p.bd).cliente(cliente)
        return (cliente,)

    def _resumen(self, c: Centinela, prop: Mapping[str, Any], nombres: Mapping[str, str]) -> dict[str, Any]:
        s = c.cfg.servicios.get(prop["servicio"])
        regla = prop["regla"]
        aplicable = prop["estado"] == PENDIENTE or (prop["estado"] == APROBADA and not prop["aplicada"])
        claves = ("id", "cliente", "servicio", "ventana", "creada", "ultima", "veces", "decision", "estado",
                  "prioridad", "asignada", "caduca")  # fmt: skip
        return {
            **{k: prop[k] for k in claves},
            "cliente_nombre": nombres.get(prop["cliente"], prop["cliente"]),
            "dominio": (s.dominio if s else "") or prop["servicio"].rpartition("/")[2],
            "waf": s.waf if s else None, "waf_nombre": _detalle_waf(s.waf) if s else None,
            "con_regla": regla is not None, "regla_neutra": str(regla) if regla else "",
            "veredicto": prop["datos"].get("veredicto"), "motivo": prop["datos"].get("motivo", ""),
            "aplicada": bool(prop["aplicada"]),
            "puede_aplicar": bool(regla) and aplicable and c.puede_aplicar(prop["servicio"]),
        }  # fmt: skip

    def _nombres(self, p: Peticion) -> dict[str, str]:
        return {c["id"]: c["nombre"] for c in Inventario(p.bd).clientes()}

    def cola(self, p: Peticion) -> Any:
        clientes = self._filtro_clientes(p)
        estado, prioridad = p.consulta.get("estado"), _entero(p.consulta, "prioridad")
        if estado and estado not in ESTADOS:
            raise Rechazo(400, "El filtro de estado debe ser pendiente, aprobada, rechazada o caducada.")
        if prioridad is not None and prioridad not in (1, 2, 3):
            raise Rechazo(400, "El filtro de prioridad debe ser 1, 2 o 3.")
        lista = p.bd.propuestas(estado=estado or None, clientes=clientes)
        if prioridad:
            lista = [x for x in lista if x["prioridad"] == prioridad]
        lista.sort(key=lambda x: (x["prioridad"], -x["ventana"], -x["creada"], x["id"]))
        c, nombres = self._central(p), self._nombres(p)
        return {"total": len(lista), "propuestas": [self._resumen(c, x, nombres) for x in lista[:MAX_LISTA]]}

    def _propuesta(self, p: Peticion) -> dict[str, Any]:
        return p.bd.propuesta(_ruta_ident(p.partes[0], ID_PROPUESTA), p.usuario.clientes_visibles())

    def propuesta(self, p: Peticion) -> Any:
        prop, c = self._propuesta(p), self._central(p)
        decide = p.usuario.puede("decidir", prop["cliente"])
        regla, error = None, ""
        try:
            compilada = c.compila(prop)
            if compilada:
                regla = {k: getattr(compilada, k) for k in ("waf", "cuerpo", "accion", "avisos")}
        except CentinelaError as e:
            error = self.limpia(en_claro(e))
        asignables = [u.nombre for u in Acceso(p.bd).usuarios() if u.puede("decidir", prop["cliente"])]
        return {
            **self._resumen(c, prop, self._nombres(p)), "datos": prop["datos"], "regla": regla, "regla_error": error,
            "notas": [{k: n[k] for k in ("fecha", "usuario", "texto")} for n in p.bd.notas(prop["id"])],
            "historial": [
                {"fecha": x["fecha"], "usuario": x["persona"], "accion": x["accion"], "motivo": x["motivo"]}
                for x in p.bd.auditoria(prop["id"])
            ],
            "puede_decidir": decide, "asignables": asignables if decide else [],
        }  # fmt: skip

    def _decidible(self, p: Peticion) -> dict[str, Any]:
        prop = self._propuesta(p)
        if not p.usuario.puede("decidir", prop["cliente"]):
            raise Rechazo(403, "solo puedes consultar este cliente")
        return prop

    def decide(self, p: Peticion) -> Any:
        pid = self._decidible(p)["id"]
        _solo(p.cuerpo, "accion", "motivo")
        accion = p.cuerpo.get("accion")
        if accion not in ("aprobar", "aplicar", "rechazar"):
            raise Rechazo(422, "La acción no es válida: se puede aprobar, aplicar o rechazar.")
        motivo = _texto(p.cuerpo, "motivo", MAX_MOTIVO, defecto="")
        if accion == "rechazar" and not motivo.strip():
            raise Rechazo(422, "Escribe el motivo del rechazo.")
        with self._decisiones:
            caduca = self._central(p).decide(p.usuario, pid, accion, motivo)
        ahora = p.bd.propuesta(pid)
        return {"ok": True, "estado": ahora["estado"], "caduca": caduca, "aplicada": bool(ahora["aplicada"])}

    def asigna(self, p: Peticion) -> Any:
        pid = self._decidible(p)["id"]
        _solo(p.cuerpo, "usuario")
        if "usuario" not in p.cuerpo:
            raise Rechazo(422, "Indica a quién se asigna la alerta, o que queda sin asignar.")
        nombre = _opcional(p.cuerpo, "usuario", str)
        cliente = p.bd.propuesta(pid)["cliente"]
        destino = None
        if nombre is not None:
            destino = next((u for u in Acceso(p.bd).usuarios() if u.nombre == nombre), None)
            if destino is None or not destino.puede("decidir", cliente):
                raise Rechazo(422, "no se puede asignar a ese usuario")
        self._central(p).asigna(p.usuario, pid, destino)
        return {"ok": True, "asignada": nombre}

    def nota(self, p: Peticion) -> Any:
        pid = self._decidible(p)["id"]
        _solo(p.cuerpo, "texto")
        self._central(p).comenta(p.usuario, pid, _texto(p.cuerpo, "texto", 10_000))
        return {"ok": True}

    def auditoria(self, p: Peticion) -> Any:
        clientes, desde = self._filtro_clientes(p), _entero(p.consulta, "desde") or 0
        decisiones = [
            {"id": x["id"], "propuesta": x["propuesta"], "cliente": x["cliente"], "servicio": x["servicio"],
             "fecha": x["fecha"], "usuario": x["persona"], "accion": x["accion"], "motivo": x["motivo"]}
            for x in p.bd.historial(clientes, desde)
        ]  # fmt: skip
        admin: list[dict[str, Any]] = []
        if p.usuario.puede("administrar"):
            admin = p.bd.auditoria_admin(desde)
            if cid := p.consulta.get("cliente"):
                admin = [
                    x
                    for x in admin
                    if x["objeto"] == f"cliente:{cid}" or x["objeto"].partition(":")[2].startswith(f"{cid}/")
                ]
        return {"decisiones": decisiones[-MAX_LISTA:], "administracion": admin[-MAX_LISTA:]}

    # --- salud ---------------------------------------------------------------------

    @staticmethod
    def _atraso(bd: Almacen, s: Servicio) -> tuple[int | None, bool]:
        """Segundos desde el final de la última ventana procesada, y si está dentro de lo normal."""
        ultima = bd.ultima_ventana(s.nombre)
        if ultima is None:
            return None, False
        atraso = max(0, int(time.time()) - ultima - s.ventana_minutos * 60)
        return atraso, atraso <= (3 * s.ventana_minutos + s.retraso_minutos) * 60

    def salud(self, p: Peticion) -> Any:
        cfg, _ = self._lee(p)
        estados = [self._atraso(p.bd, s) for s in cfg.servicios.values()]
        atrasos = [a for a, _ in estados if a is not None]
        bien = self.vigia.vivo() and not cfg.errores and all(b for _, b in estados)
        bien = bien and not set(self.vigia.errores) & set(cfg.servicios)
        return {"ok": bien, "atraso_maximo_minutos": max(atrasos) // 60 if atrasos else None}

    def _salud_avisos(
        self, bd: Almacen, cliente: Mapping[str, Any], cfg: Config, entorno: Mapping[str, str], admin: bool
    ) -> Any:
        fallos = {f["canal"]: f for f in bd.fallos_aviso(cliente["id"])}
        vigentes = {clave_canal("cliente", a): a for a in cliente["avisos"]}
        globales = {clave_canal("global", a) for a in cfg.avisos or [{"tipo": "consola"}]}
        problemas = []
        for clave, aviso in vigentes.items():
            try:
                crea_canales([aviso], entorno)
            except (CentinelaError, OSError, ValueError) as e:
                detalle = self.limpia(en_claro(e)) if isinstance(e, CentinelaError) else type(e).__name__
                problemas.append({"tipo": aviso["tipo"], "ambito": "cliente", "error": detalle, "fecha": None})
                fallos.pop(clave, None)
        for clave, f in fallos.items():
            ambito, tipo, _ = clave.split(":", 2)
            if clave not in (vigentes if ambito == "cliente" else globales):
                continue  # ese canal ya no existe
            problemas.append({"tipo": tipo, "ambito": ambito, "error": self.limpia(f["error"]), "fecha": f["fecha"]})
        if not admin:
            for x in problemas:
                x["error"] = "el aviso no se está entregando"
        return {"ok": not problemas, "fallos": problemas}

    def _salud_servicio(self, p: Peticion, cfg: Config, fila: Mapping[str, Any], cliente: Mapping[str, Any]) -> Any:
        nombre = f"{cliente['id']}/{fila['id']}"
        s, admin = cfg.servicios.get(nombre), p.usuario.puede("administrar")
        config = fila["config"]
        fuera: dict[str, Any] = {
            "id": fila["id"], "nombre": nombre, "activo": fila["activo"], "waf": config.get("waf"),
            "waf_nombre": _detalle_waf(str(config.get("waf"))), "dominio": config.get("dominio", ""),
            "conexion": config.get("conexion"), "estado": "baja", "error": "", "ultima_ventana": None,
            "atraso_minutos": None, "historico_pct": 0, "aplica": False,
        }  # fmt: skip
        if admin:
            fuera["config"] = config
        error = cfg.errores.get(nombre) or (self.vigia.errores.get(nombre) if s else None)
        if s:
            atraso, bien = self._atraso(p.bd, s)
            ahora = int(time.time())
            hechas = len(p.bd.procesadas(nombre, ahora - s.dias_base * DIA, ahora))
            estado = "bien" if bien else "sin_datos" if atraso is None else "atrasado"
            fuera |= {
                "estado": "aprendiendo" if nombre in self.vigia.cargando else estado,
                "ultima_ventana": p.bd.ultima_ventana(nombre),
                "atraso_minutos": None if atraso is None else atraso // 60,
                "historico_pct": min(100, round(100 * hechas * s.ventana_minutos * 60 / (s.dias_base * DIA))),
                "aplica": bool(s.waf == "cloudflare" and s.zona and cfg.cloudflare.get("permitir_aplicar")),
            }  # fmt: skip
        if error:
            fuera["estado"] = "error"
            fuera["error"] = self.limpia(error) if admin else "no se está vigilando: avisa al administrador"
        return fuera

    def clientes(self, p: Peticion) -> Any:
        cfg, entorno = self._lee(p)
        inv, visibles = Inventario(p.bd), p.usuario.clientes_visibles()
        admin, fuera = p.usuario.puede("administrar"), []
        for c in inv.clientes():
            if visibles is not None and c["id"] not in visibles:
                continue
            servicios = [self._salud_servicio(p, cfg, f, c) for f in inv.servicios(c["id"])]
            avisos = [
                {"tipo": a["tipo"], "firmado": bool(a.get("firma_env")), "ca": os.path.basename(a.get("ca") or ""),
                 "permitir_http": bool(a.get("permitir_http")),
                 "configurado": a["tipo"] == "consola" or bool(entorno.get(a.get("url_env", "")))}
                for a in c["avisos"]
            ]  # fmt: skip
            salud = self._salud_avisos(p.bd, c, cfg, entorno, admin)
            activos = [s for s in servicios if s["activo"] and c["activo"]]
            fuera.append({
                **{k: c[k] for k in ("id", "nombre", "contacto", "activo", "usar_llm")}, "avisos": avisos,
                "salud": {"ok": salud["ok"] and all(s["estado"] == "bien" for s in activos), "avisos": salud["fallos"]},
                "servicios": servicios,
            })  # fmt: skip
        return {"clientes": fuera}

    # --- secretos y certificados ---------------------------------------------------

    def _ca(self, nombre: Any) -> str:
        """Solo un nombre de fichero dentro de ``ca/``, junto a la configuración."""
        if not isinstance(nombre, str) or not NOMBRE_CA.fullmatch(nombre) or ".." in nombre:
            raise Rechazo(422, "Certificado: pon solo el nombre de un fichero de la carpeta ca/ del servidor.")
        ruta = self.cfg_viva.dir_ca / nombre
        if not ruta.is_file():
            raise Rechazo(422, "Certificado: no existe ese fichero en la carpeta ca/ del servidor.")
        try:
            ssl.create_default_context(cafile=str(ruta))
        except (OSError, ValueError) as e:
            raise Rechazo(422, "Certificado: el fichero no es un certificado válido.") from e
        return str(ruta)

    def _guarda_secretos(self, cfg: Config, secretos: Mapping[str, str]) -> None:
        del_servidor = {str(cfg.cloudflare.get("secreto_env", ""))}
        for modelo in (cfg.llm or {}, (cfg.llm or {}).get("juez") or {}):
            del_servidor.add(str(modelo.get("secreto_env", "")))
        del_servidor |= {str(a[k]) for a in cfg.avisos for k in ("url_env", "firma_env") if a.get(k)}
        for nombre in secretos:
            if nombre in del_servidor:
                raise Rechazo(422, "Ese identificador coincide con un secreto del propio servidor: elige otro.")
            if nombre in os.environ:
                raise Rechazo(422, "Ese secreto viene del entorno del servidor: hay que cambiarlo allí.")
        for nombre, valor in secretos.items():
            escribe_secreto(self.cfg_viva.secretos, nombre, valor)

    def _avisos(
        self, cliente: str, actuales: list[dict[str, Any]], pedidos: list[Any]
    ) -> tuple[list[dict[str, Any]], dict[str, str], list[str]]:
        """De lo que pide el administrador (direcciones) a lo que se guarda (nombres de variable)."""
        antes = {a["tipo"]: a for a in actuales}
        fuera: dict[str, dict[str, Any]] = {}
        secretos: dict[str, str] = {}
        cambiados: list[str] = []
        for x in pedidos:
            if not isinstance(x, dict):
                raise Rechazo(422, "Los canales de aviso no tienen el formato esperado.")
            _solo(x, "tipo", "url", "firma", "ca", "permitir_http")
            tipo = x.get("tipo")
            if tipo not in CANALES or tipo in fuera:
                raise Rechazo(422, "Solo puede haber un aviso de cada tipo: consola, Teams, Slack o webhook.")
            if tipo == "consola":
                fuera[tipo] = {"tipo": tipo}
                continue
            previo = antes.get(tipo, {})
            a: dict[str, Any] = {"tipo": tipo}
            if x.get("ca"):
                a["ca"] = self._ca(x["ca"])
            if _opcional(x, "permitir_http", bool):
                a["permitir_http"] = True
            url, firma = _opcional(x, "url", str), _opcional(x, "firma", str)
            mismo_destino = all(a.get(k) == previo.get(k) for k in ("ca", "permitir_http"))
            if not url and not (previo and mismo_destino):
                raise Rechazo(
                    422, f"Aviso de {tipo}: escribe la dirección del canal (otra vez si cambia cómo se conecta)."
                )
            a["url_env"] = previo.get("url_env") or nombre_secreto(cliente, f"aviso-{tipo}-url")
            if url:
                try:
                    valida_url(url.strip(), bool(a.get("permitir_http")))
                except ConfigError as e:
                    raise Rechazo(422, f"Aviso de {tipo}: {e.claro}") from e
                except ValueError as e:
                    raise Rechazo(422, f"Aviso de {tipo}: la dirección no es válida.") from e
                secretos[a["url_env"]] = url.strip()
                cambiados.append(f"url de {tipo} nueva")
            if firma:
                a["firma_env"] = previo.get("firma_env") or nombre_secreto(cliente, f"aviso-{tipo}-firma")
                secretos[a["firma_env"]] = firma
                cambiados.append(f"firma de {tipo} nueva")
            elif firma is None and previo.get("firma_env"):
                a["firma_env"] = previo["firma_env"]
            fuera[tipo] = a
        return list(fuera.values()), secretos, cambiados

    def _escribe(self, p: Peticion, cambio: Callable[[Inventario], dict[str, str]]) -> None:
        """Inventario, secretos y auditoría a la vez: si algo falla, no queda el cambio."""
        cfg, _ = self._lee(p)
        with self.cfg_viva.cerrojo, p.bd.transaccion():
            secretos = cambio(Inventario(p.bd, p.usuario.nombre))
            self._guarda_secretos(cfg, secretos)
        self.vigia.despierta.set()

    # --- clientes ------------------------------------------------------------------

    def alta_cliente(self, p: Peticion) -> Any:
        _solo(p.cuerpo, "id", "nombre", "contacto", "usar_llm", "avisos")
        cid = _ident(p.cuerpo.get("id"), "cliente")
        nombre = _texto(p.cuerpo, "nombre", 100)
        contacto = _texto(p.cuerpo, "contacto", 200, defecto="")
        usar_llm = _opcional(p.cuerpo, "usar_llm", bool)
        pedidos = _opcional(p.cuerpo, "avisos", list) or []

        def hace(inv: Inventario) -> dict[str, str]:
            avisos, secretos, _ = self._avisos(cid, [], pedidos)
            inv.alta_cliente(cid, nombre, contacto=contacto, usar_llm=usar_llm is not False, avisos=avisos)
            return secretos

        self._escribe(p, hace)
        return {"ok": True, "id": cid}

    def cambia_cliente(self, p: Peticion) -> Any:
        cid = _ruta_ident(p.partes[0])
        _solo(p.cuerpo, "nombre", "contacto", "usar_llm", "avisos", "activo")
        cambios = {k: _opcional(p.cuerpo, k, str) for k in ("nombre", "contacto")}
        cambios |= {k: _opcional(p.cuerpo, k, bool) for k in ("usar_llm", "activo")}
        pedidos = _opcional(p.cuerpo, "avisos", list)

        def hace(inv: Inventario) -> dict[str, str]:
            avisos: list[dict[str, Any]] | None = None
            secretos: dict[str, str] = {}
            cambiados: list[str] = []
            if pedidos is not None:
                avisos, secretos, cambiados = self._avisos(cid, inv.cliente(cid)["avisos"], pedidos)
            inv.cambia_cliente(cid, **cambios, avisos=avisos, nota=", ".join(cambiados))
            return secretos

        self._escribe(p, hace)
        return {"ok": True}

    # --- conexiones ----------------------------------------------------------------

    def _datos(self, tipo: str, datos: Mapping[str, Any]) -> dict[str, Any]:
        d = {k: v for k, v in datos.items() if v not in (None, "")}
        for k, v in d.items():
            if k in _NUMEROS:
                etiqueta, minimo, maximo = _NUMEROS[k]
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not minimo <= v <= maximo:
                    raise Rechazo(422, f"{etiqueta} debe estar entre {minimo} y {maximo}.")
            elif k == "permitir_http":
                if not isinstance(v, bool):
                    raise Rechazo(422, "«Permitir conexión sin cifrar» solo puede estar activado o desactivado.")
            elif not isinstance(v, str) or len(v) > 500:
                raise Rechazo(422, "Los datos de la conexión deben ser textos de como mucho 500 caracteres.")
        if "ca" in d:
            d["ca"] = self._ca(d["ca"])
        if d.get("permitir_http") is False:
            del d["permitir_http"]
        if self.url_demo and tipo == "cloudflare" and "url" not in d:
            d |= {"url": self.url_demo, "pausa": 0}
        return d

    def conexiones(self, p: Peticion) -> Any:
        cid = _ruta_ident(p.partes[0])
        _, entorno = self._lee(p)
        inv = Inventario(p.bd)
        inv.cliente(cid)
        servicios = inv.servicios(cid)
        fuera = []
        for c in inv.conexiones(cid):
            datos = dict(c["datos"])
            for k in ("ca", "ruta"):
                if datos.get(k):
                    datos[k] = os.path.basename(datos[k])
            usan = [
                s["id"] for s in servicios if c["id"] in (s["config"].get("conexion"), s["config"].get("conexion_waf"))
            ]
            fuera.append({
                "id": c["id"], "tipo": c["tipo"], "datos": datos, "activo": c["activo"],
                "tiene_secreto": bool(entorno.get(c["secreto_env"])) if c["secreto_env"] else False, "servicios": usan,
            })  # fmt: skip
        return {"conexiones": fuera}

    def alta_conexion(self, p: Peticion) -> Any:
        cliente = _ruta_ident(p.partes[0])
        _solo(p.cuerpo, "id", "tipo", "datos", "secreto")
        cid, tipo = _ident(p.cuerpo.get("id"), "conexión"), _texto(p.cuerpo, "tipo", 40)
        if tipo == "fichero":
            raise Rechazo(422, "las conexiones de fichero no se crean desde la API")
        if tipo not in TIPOS:
            raise Rechazo(422, "Elige un tipo de conexión: Cloudflare, Splunk, Cortex XSIAM u OpenSearch.")
        pedidos = _opcional(p.cuerpo, "datos", dict) or {}
        secreto = _opcional(p.cuerpo, "secreto", str)
        if tipo in CON_SECRETO and not (secreto and secreto.strip()):
            raise Rechazo(422, "Falta el secreto de la conexión.")

        def hace(inv: Inventario) -> dict[str, str]:
            datos = self._datos(tipo, pedidos)
            nombre = inv.alta_conexion(cliente, cid, tipo, datos, con_secreto=bool(secreto))
            return {nombre: secreto} if secreto else {}

        self._escribe(p, hace)
        return {"ok": True, "id": cid}

    def cambia_conexion(self, p: Peticion) -> Any:
        cliente, cid = _ruta_ident(p.partes[0]), _ruta_ident(p.partes[1])
        _solo(p.cuerpo, "datos", "secreto", "activo")
        pedidos = _opcional(p.cuerpo, "datos", dict)
        secreto = _opcional(p.cuerpo, "secreto", str)
        activo = _opcional(p.cuerpo, "activo", bool)
        if secreto is not None and not secreto.strip():
            raise Rechazo(422, "el secreto no puede estar vacío")

        def hace(inv: Inventario) -> dict[str, str]:
            c = inv.conexion(cliente, cid)
            if c["tipo"] == "fichero":
                raise Rechazo(422, "las conexiones de fichero no se cambian desde la API")
            datos = None if pedidos is None else self._datos(c["tipo"], pedidos)
            movido = datos is not None and any(datos.get(k) != c["datos"].get(k) for k in DESTINO)
            if movido and c["secreto_env"] and not secreto:
                raise Rechazo(422, "al cambiar la dirección o la forma de conectar hay que volver a enviar el secreto")
            nombre = inv.cambia_conexion(
                cliente, cid, datos, activo=activo, con_secreto=True if secreto else None,
                nota="secreto nuevo" if secreto else "",
            )  # fmt: skip
            return {nombre: secreto} if secreto else {}

        self._escribe(p, hace)
        return {"ok": True}

    def _cloudflare(self, p: Peticion, conexion: Mapping[str, Any]) -> Cloudflare:
        _, entorno = self._lee(p)
        if conexion["tipo"] != "cloudflare" or not conexion["activo"]:
            raise Rechazo(422, "hace falta una conexión de Cloudflare activa")
        token = entorno.get(conexion["secreto_env"], "")
        if not token:
            raise Rechazo(422, "a la conexión le falta el secreto")
        return Cloudflare(token, str(conexion["datos"].get("url", API)))

    def zonas(self, p: Peticion) -> Any:
        cliente = _ruta_ident(p.partes[0])
        _solo(p.cuerpo, "conexion")
        cid = _ident(p.cuerpo.get("conexion"), "conexión")
        api = self._cloudflare(p, Inventario(p.bd).conexion(cliente, cid))
        try:
            return {"zonas": [{"id": z.id, "nombre": z.nombre, "plan": z.plan} for z in api.zonas()]}
        except (KeyError, TypeError) as e:
            raise ServicioExternoError("respuesta inesperada de Cloudflare") from e

    def prueba(self, p: Peticion) -> Any:
        """Lee la última ventana cerrada y la cuenta, sin guardar nada."""
        cliente, cid = _ruta_ident(p.partes[0]), _ruta_ident(p.partes[1])
        _solo(p.cuerpo, "servicio", "config")
        inv = Inventario(p.bd)
        conexion = inv.conexion(cliente, cid)
        if conexion["tipo"] == "fichero":
            raise Rechazo(422, "las conexiones de fichero no se prueban desde la API")
        config = _opcional(p.cuerpo, "config", dict)
        if p.cuerpo.get("servicio") is not None:
            config = inv.servicio(cliente, _ident(p.cuerpo["servicio"], "servicio"))["config"]
        elif config is None:
            usan = [s for s in inv.servicios(cliente) if s["activo"] and s["config"].get("conexion") == cid]
            config = usan[0]["config"] if usan else None
        if config is None:
            if conexion["tipo"] != "cloudflare":
                raise Rechazo(422, "para probar esta conexión indica la configuración del servicio (consulta o índice)")
            return {"ok": True, "zonas": len(self._cloudflare(p, conexion).zonas())}
        s = inv.construye(cliente, "prueba", {**config, "conexion": cid})
        c = self._central(p, servicios={s.nombre: s})
        paso = s.ventana_minutos * 60
        v = c.lee_ventana(s, (int(time.time()) - s.retraso_minutos * 60) // paso * paso - paso)
        return {"ok": True, "peticiones": v.validos, "ilegibles": v.invalidos, "sin_ja4": v.sin_ja4,
                "sin_asn": v.sin_asn, "minutos": s.ventana_minutos}  # fmt: skip

    # --- servicios -----------------------------------------------------------------

    def _config_servicio(self, config: Mapping[str, Any]) -> None:
        for k in ("conexion", "conexion_waf"):
            if config.get(k) is not None:
                _ident(config[k], "conexión")
        dominio = config.get("dominio")
        if dominio is not None and not (isinstance(dominio, str) and len(dominio) <= 253):
            raise Rechazo(422, "El dominio debe ser un texto de como mucho 253 caracteres.")

    def alta_servicio(self, p: Peticion) -> Any:
        cliente = _ruta_ident(p.partes[0])
        sid = _ident(p.cuerpo.get("id"), "servicio")
        config = {k: v for k, v in p.cuerpo.items() if k != "id"}
        self._config_servicio(config)

        def hace(inv: Inventario) -> dict[str, str]:
            inv.alta_servicio(cliente, sid, config)
            return {}

        self._escribe(p, hace)
        return {"ok": True, "id": sid, "nombre": f"{cliente}/{sid}"}

    def cambia_servicio(self, p: Peticion) -> Any:
        cliente, sid = _ruta_ident(p.partes[0]), _ruta_ident(p.partes[1])
        activo = _opcional(p.cuerpo, "activo", bool)
        cambios = {k: v for k, v in p.cuerpo.items() if k != "activo"}
        self._config_servicio(cambios)

        def hace(inv: Inventario) -> dict[str, str]:
            inv.cambia_servicio(cliente, sid, cambios or None, activo=activo)
            return {}

        self._escribe(p, hace)
        return {"ok": True}

    # --- usuarios ------------------------------------------------------------------

    def usuarios(self, p: Peticion) -> Any:
        acceso = Acceso(p.bd)
        bloqueados = acceso.bloqueados()
        return {
            "usuarios": [
                {"nombre": u.nombre, "rol": u.rol, "clientes": list(u.clientes), "activo": u.activo,
                 "bloqueado": u.nombre in bloqueados, "bloqueado_hasta": bloqueados.get(u.nombre)}
                for u in acceso.usuarios()
            ]
        }  # fmt: skip

    @staticmethod
    def _lista_clientes(cuerpo: Mapping[str, Any]) -> list[str] | None:
        lista: list[str] | None = _opcional(cuerpo, "clientes", list)
        if lista is not None:
            for x in lista:
                _ident(x, "cliente")
        return lista

    def alta_usuario(self, p: Peticion) -> Any:
        _solo(p.cuerpo, "nombre", "clave", "rol", "clientes")
        nombre, clave = _texto(p.cuerpo, "nombre", 64), _texto(p.cuerpo, "clave", 1_024)
        rol, clientes = _texto(p.cuerpo, "rol", 20), self._lista_clientes(p.cuerpo) or []
        Acceso(p.bd, p.usuario.nombre).alta_usuario(nombre, clave, rol, clientes)
        return {"ok": True, "nombre": nombre}

    def cambia_usuario(self, p: Peticion) -> Any:
        nombre = _ruta_ident(p.partes[0], NOMBRE)
        _solo(p.cuerpo, "rol", "clientes", "activo", "clave", "desbloquear")
        rol, clave = _opcional(p.cuerpo, "rol", str), _opcional(p.cuerpo, "clave", str)
        activo, desbloquear = _opcional(p.cuerpo, "activo", bool), _opcional(p.cuerpo, "desbloquear", bool)
        clientes = self._lista_clientes(p.cuerpo)
        acceso = Acceso(p.bd, p.usuario.nombre)
        with p.bd.transaccion():
            acceso.usuario(nombre)
            if rol is not None or clientes is not None or activo is not None:
                acceso.cambia_usuario(nombre, rol=rol, clientes=clientes, activo=activo)
            if clave is not None:
                acceso.cambia_clave(nombre, clave)
            if desbloquear:
                acceso.desbloquea(nombre)
        return {"ok": True}


def ip_de(cabeceras: list[str], par: str, detras_de_proxy: bool) -> str:
    """Con proxy, la dirección que él ha añadido (la última). Sin él, la cabecera no vale nada."""
    if detras_de_proxy and cabeceras:
        ultima = ",".join(cabeceras).rsplit(",", 1)[-1].strip()
        try:
            return str(ipaddress.ip_address(ultima))
        except ValueError:
            pass
    return par
