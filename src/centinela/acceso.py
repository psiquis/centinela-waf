"""Usuarios, contraseñas, sesiones y permisos del modo SOC."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass

from centinela.almacen import Almacen
from centinela.cerrojos import Cerrojos
from centinela.errores import CentinelaError, ConfigError, NoExisteError

ROLES = ("admin", "analista", "lectura")
ACCIONES = ("ver", "decidir", "administrar")
NOMBRE = re.compile(r"[a-z0-9][a-z0-9._@-]{0,63}")
RESERVADOS = {"centinela", "consola"}  # firman en la auditoría lo que no hace un usuario
MIN_CLAVE, MAX_CLAVE = 12, 1_024
MAX_FALLOS, BLOQUEO = 5, 15 * 60
SESION = 12 * 3_600
_N, _R, _P = 2**17, 8, 1
# cada cálculo pide 128 MB: sin tope, muchos intentos a la vez agotan la memoria
_CALCULOS = threading.BoundedSemaphore(2)
# los intentos sobre una cuenta van de uno en uno: así no pasan del límite, y los buenos solo hacen cola
_CUENTAS = Cerrojos()


@dataclass(frozen=True)
class Usuario:
    nombre: str
    rol: str
    clientes: tuple[str, ...] = ()
    activo: bool = True

    def puede(self, accion: str, cliente: str | None = None) -> bool:
        """El único sitio donde se decide qué puede hacer cada cual."""
        if accion not in ACCIONES:
            raise ValueError(f"acción desconocida: {accion}")
        if not self.activo:
            return False
        if self.rol == "admin":
            return True
        if accion == "administrar" or cliente not in self.clientes:
            return False
        return accion == "ver" or self.rol == "analista"

    def atiende(self, cliente: str) -> bool:
        """Si es de quienes llevan ese cliente. Un administrador lo ve todo, pero no por eso lo atiende."""
        return self.activo and self.rol != "lectura" and cliente in self.clientes

    def clientes_visibles(self) -> tuple[str, ...] | None:
        """Para filtrar consultas: None es «todos»."""
        if not self.activo:
            return ()
        return None if self.rol == "admin" else self.clientes


def _scrypt(clave: str, sal: bytes, n: int, r: int, p: int) -> bytes:
    # surrogatepass: un texto raro llegado por JSON es una clave equivocada, no un fallo del programa
    with _CALCULOS:
        datos = clave.encode("utf-8", "surrogatepass")
        return hashlib.scrypt(datos, salt=sal, n=n, r=r, p=p, maxmem=256 * 1024 * 1024)


def _cifra(clave: str) -> str:
    if not MIN_CLAVE <= len(clave) <= MAX_CLAVE:
        raise ConfigError(f"la clave debe tener entre {MIN_CLAVE} y {MAX_CLAVE} caracteres")
    sal = secrets.token_bytes(16)
    return f"scrypt${_N}${_R}${_P}${sal.hex()}${_scrypt(clave, sal, _N, _R, _P).hex()}"


def _coincide(clave: str, guardada: str) -> bool:
    _, n, r, p, sal, esperado = guardada.split("$")
    return hmac.compare_digest(_scrypt(clave, bytes.fromhex(sal), int(n), int(r), int(p)), bytes.fromhex(esperado))


# se calcula contra esto cuando no hay usuario, para que responder cueste lo mismo
_RELLENO = f"scrypt${_N}${_R}${_P}${'00' * 16}${'00' * 64}"


def _huella(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _usuario(f: sqlite3.Row) -> Usuario:
    return Usuario(f["nombre"], f["rol"], tuple(json.loads(f["clientes"])), bool(f["activo"]))


class Acceso:
    def __init__(self, almacen: Almacen, actor: str = "centinela"):
        self.bd, self.actor = almacen, actor

    def _audita(self, accion: str, nombre: str, detalle: str = "") -> None:
        self.bd.audita_admin(self.actor, accion, f"usuario:{nombre}", detalle)

    # --- usuarios ------------------------------------------------------------------

    def _valida_permisos(self, rol: str, clientes: Iterable[str]) -> list[str]:
        if rol not in ROLES:
            claro = "El rol no es válido: elige administrador, analista o solo lectura."
            raise ConfigError(f"rol no válido. Opciones: {', '.join(ROLES)}", claro=claro)
        if isinstance(clientes, str):
            raise ConfigError("clientes: se esperaba una lista", claro="Los clientes deben ir en una lista.")
        lista = sorted(set(clientes))  # en un admin, que los ve todos, son los que atiende
        existen = {f[0] for f in self.bd.bd.execute("SELECT id FROM clientes")}
        if faltan := [c for c in lista if c not in existen]:
            raise ConfigError(f"no existe el cliente {', '.join(faltan)}")
        return lista

    def usuarios(self) -> list[Usuario]:
        return [_usuario(f) for f in self.bd.bd.execute("SELECT * FROM usuarios ORDER BY nombre")]

    def usuario(self, nombre: str) -> Usuario:
        f = self.bd.bd.execute("SELECT * FROM usuarios WHERE nombre=?", (nombre,)).fetchone()
        if f is None:
            raise NoExisteError(f"no existe el usuario {nombre}")
        return _usuario(f)

    def alta_usuario(self, nombre: str, clave: str, rol: str, clientes: Iterable[str] = ()) -> Usuario:
        if not NOMBRE.fullmatch(nombre) or nombre in RESERVADOS:
            raise ConfigError("nombre de usuario no válido: usa minúsculas, números y . _ @ -")
        cifrada = _cifra(clave)
        with self.bd.transaccion():
            lista = self._valida_permisos(rol, clientes)
            if self.bd.bd.execute("SELECT 1 FROM usuarios WHERE nombre=?", (nombre,)).fetchone():
                raise CentinelaError(f"ya existe el usuario {nombre}")
            self.bd.bd.execute(
                "INSERT INTO usuarios (nombre,clave,rol,clientes,activo,creado) VALUES (?,?,?,?,1,?)",
                (nombre, cifrada, rol, json.dumps(lista), int(time.time())),
            )
            self._audita("alta", nombre, f"rol={rol}, clientes={','.join(lista)}")
        return self.usuario(nombre)

    def cambia_usuario(
        self, nombre: str, *, rol: str | None = None, clientes: Iterable[str] | None = None, activo: bool | None = None
    ) -> Usuario:
        with self.bd.transaccion():
            u = self.usuario(nombre)
            nuevo_rol = u.rol if rol is None else rol
            lista = self._valida_permisos(nuevo_rol, u.clientes if clientes is None else clientes)
            nuevo_activo = u.activo if activo is None else bool(activo)
            if u.rol == "admin" and u.activo and (nuevo_rol != "admin" or not nuevo_activo):
                self._queda_otro_admin(nombre)
            self.bd.bd.execute(
                "UPDATE usuarios SET rol=?, clientes=?, activo=? WHERE nombre=?",
                (nuevo_rol, json.dumps(lista), int(nuevo_activo), nombre),
            )
            if not nuevo_activo:
                self.bd.bd.execute("DELETE FROM sesiones WHERE usuario=?", (nombre,))
            accion = "baja" if u.activo and not nuevo_activo else "cambio"
            cambios = [
                f"{k}={antes} → {despues}"
                for k, antes, despues in (
                    ("rol", u.rol, nuevo_rol),
                    ("clientes", ",".join(u.clientes) or "(nada)", ",".join(lista) or "(nada)"),
                    ("activo", u.activo, nuevo_activo),
                )
                if antes != despues
            ]
            self._audita(accion, nombre, ", ".join(cambios) or "sin cambios")
        return self.usuario(nombre)

    def _queda_otro_admin(self, nombre: str) -> None:
        q = "SELECT 1 FROM usuarios WHERE rol='admin' AND activo=1 AND nombre<>? LIMIT 1"
        if not self.bd.bd.execute(q, (nombre,)).fetchone():
            raise CentinelaError("es el último administrador activo: antes hay que dar de alta otro")

    def bloqueados(self, ahora: int | None = None) -> dict[str, int]:
        """Usuarios con la entrada cerrada por fallos, y hasta cuándo."""
        t = int(time.time()) if ahora is None else ahora
        q = "SELECT nombre, bloqueado_hasta FROM usuarios WHERE bloqueado_hasta>?"
        return {f[0]: f[1] for f in self.bd.bd.execute(q, (t,))}

    def desbloquea(self, nombre: str) -> None:
        with self.bd.transaccion():
            self.usuario(nombre)
            self.bd.bd.execute("UPDATE usuarios SET fallos=0, bloqueado_hasta=0 WHERE nombre=?", (nombre,))
            self._audita("desbloqueo", nombre)

    def cambia_clave(self, nombre: str, clave: str) -> None:
        """Cierra las sesiones abiertas y levanta el bloqueo."""
        cifrada = _cifra(clave)
        with self.bd.transaccion():
            self.usuario(nombre)
            self.bd.bd.execute(
                "UPDATE usuarios SET clave=?, fallos=0, bloqueado_hasta=0 WHERE nombre=?", (cifrada, nombre)
            )
            self.bd.bd.execute("DELETE FROM sesiones WHERE usuario=?", (nombre,))
            self._audita("cambio de clave", nombre)

    def cambia_clave_propia(self, nombre: str, actual: str, nueva: str, token: str, ahora: int | None = None) -> None:
        """Exige la clave actual, que cuenta para el bloqueo, y conserva solo la sesión desde la que se pide."""
        t = int(time.time()) if ahora is None else ahora
        guardada = self._comprueba(nombre, actual, t)
        if guardada is None:
            raise CentinelaError("la clave actual no es correcta, o la cuenta está bloqueada unos minutos")
        if nueva == actual:
            raise CentinelaError("la clave nueva tiene que ser distinta de la actual")
        cifrada = _cifra(nueva)
        with self.bd.transaccion():
            q = "UPDATE usuarios SET clave=?, fallos=0, bloqueado_hasta=0 WHERE nombre=? AND activo=1 AND clave=?"
            if not self.bd.bd.execute(q, (cifrada, nombre, guardada)).rowcount:
                raise CentinelaError("la cuenta ha cambiado mientras tanto: vuelve a intentarlo")
            self.bd.bd.execute("DELETE FROM sesiones WHERE usuario=? AND huella<>?", (nombre, _huella(token)))
            self._audita("cambio de clave", nombre)

    def desactiva(self, nombre: str) -> None:
        self.cambia_usuario(nombre, activo=False)

    # --- sesiones ------------------------------------------------------------------

    def _comprueba(self, nombre: str, clave: str, ahora: int) -> str | None:
        """La clave guardada si la dada es la buena. Cuenta los fallos y bloquea; sin decir por qué no."""
        if len(clave) > MAX_CLAVE or not NOMBRE.fullmatch(nombre):
            _coincide("", _RELLENO)
            return None
        with _CUENTAS.de(nombre):
            q = "SELECT clave, bloqueado_hasta FROM usuarios WHERE nombre=? AND activo=1"
            f = self.bd.bd.execute(q, (nombre,)).fetchone()
            libre = f is not None and f["bloqueado_hasta"] <= ahora
            guardada = str(f["clave"]) if libre else ""
            if _coincide(clave, guardada or _RELLENO) and guardada:
                self.bd.bd.execute("UPDATE usuarios SET fallos=0, bloqueado_hasta=0 WHERE nombre=?", (nombre,))
                return guardada
            if libre:
                self._anota_fallo(nombre, ahora)
            return None

    def _anota_fallo(self, nombre: str, ahora: int) -> None:
        """Los fallos sueltos caducan: solo bloquean los que se juntan en poco tiempo."""
        with self.bd.transaccion():
            f = self.bd.bd.execute("SELECT fallos, ultimo_fallo FROM usuarios WHERE nombre=?", (nombre,)).fetchone()
            fallos, hasta = (f["fallos"] if ahora - f["ultimo_fallo"] < BLOQUEO else 0) + 1, 0
            if fallos >= MAX_FALLOS:
                fallos, hasta = 0, ahora + BLOQUEO
            q = "UPDATE usuarios SET fallos=?, bloqueado_hasta=?, ultimo_fallo=? WHERE nombre=?"
            self.bd.bd.execute(q, (fallos, hasta, ahora, nombre))

    def entra(self, nombre: str, clave: str, ahora: int | None = None) -> str | None:
        """Devuelve el token de una sesión nueva, o None sin decir por qué."""
        t = int(time.time()) if ahora is None else ahora
        guardada = self._comprueba(nombre, clave, t)
        if guardada is None:
            return None
        # una clave cifrada con menos coste del actual se vuelve a cifrar ahora que se conoce
        nueva = _cifra(clave) if guardada.split("$")[1:4] != [str(_N), str(_R), str(_P)] else guardada
        token = secrets.token_urlsafe(32)
        with self.bd.transaccion():
            # si mientras tanto le han dado de baja o cambiado la clave, no entra
            q = "UPDATE usuarios SET clave=? WHERE nombre=? AND activo=1 AND clave=?"
            if not self.bd.bd.execute(q, (nueva, nombre, guardada)).rowcount:
                return None
            self.limpia(t)
            self.bd.bd.execute("INSERT INTO sesiones VALUES (?,?,?,?,?)", (_huella(token), nombre, t, t + SESION, t))
        return token

    def sesion(
        self, token: str, ahora: int | None = None, *, inactividad: int = 0, actividad: bool = True
    ) -> Usuario | None:
        """``inactividad``, en minutos, cierra la sesión que nadie usa. Lo que la página pide sola, con
        ``actividad`` en falso, no la mantiene abierta."""
        t = int(time.time()) if ahora is None else ahora
        q = (
            "SELECT u.*, max(s.ultima, s.creada) AS usada FROM sesiones s JOIN usuarios u ON u.nombre=s.usuario "
            "WHERE s.huella=? AND s.caduca>? AND u.activo=1"
        )
        f = self.bd.bd.execute(q, (_huella(token), t)).fetchone()
        if f is None:
            return None
        if inactividad and t - f["usada"] >= inactividad * 60:
            self.sale(token)
            return None
        if actividad and t - f["usada"] >= 30:  # sin escribir en la base a cada petición
            self.bd.bd.execute("UPDATE sesiones SET ultima=? WHERE huella=?", (t, _huella(token)))
        return _usuario(f)

    def sale(self, token: str) -> None:
        self.bd.bd.execute("DELETE FROM sesiones WHERE huella=?", (_huella(token),))

    def limpia(self, ahora: int | None = None) -> None:
        """Borra las sesiones caducadas."""
        t = int(time.time()) if ahora is None else ahora
        self.bd.bd.execute("DELETE FROM sesiones WHERE caduca<=?", (t,))
