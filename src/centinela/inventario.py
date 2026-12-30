"""Clientes, conexiones y servicios del modo SOC, guardados en la base de datos.

Los secretos no entran aquí: cada conexión guarda solo el nombre de su variable, y el valor
va a ``secretos.env`` con ``escribe_secreto``. Las bajas son lógicas.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import sqlite3
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from centinela.almacen import Almacen
from centinela.aplicadores import APLICADORES
from centinela.config import CLAVES_FUENTE, Config, Servicio, _claves, _servicio
from centinela.errores import CentinelaError, ConfigError, NoExisteError, en_claro
from centinela.fuentes import TIPOS_FUENTE, crea_fuente
from centinela.http import valida_url

log = logging.getLogger("centinela")

IDENT = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
VARIABLE = re.compile(r"[A-Z_][A-Z0-9_]{0,99}")
LOCAL = "local"  # cliente implícito del modo local
# lo que se puede poner en cada tipo de conexión; las tres primeras exigen secreto
TIPOS: dict[str, set[str]] = {k: set(t.opciones) for k, t in TIPOS_FUENTE.items()}
CON_SECRETO = tuple(k for k, t in TIPOS_FUENTE.items() if t.con_secreto)
# un servicio no puede cambiar a dónde se manda el secreto ni qué fichero se lee
SOLO_DE_CONEXION = {"tipo", "url", "secreto_env", "usuario", "ca", "permitir_http", "clave_id", "tipo_clave", "ruta"}
CANALES = ("consola", "teams", "slack", "webhook")
_REPETIDO = "Ese identificador daría el mismo nombre de secreto que otro ya dado de alta: elige otro."


def _prefijo(cliente: str) -> str:
    return f"CENT_{cliente}_".upper().replace("-", "_")


def nombre_secreto(cliente: str, conexion: str) -> str:
    """Variable en la que se guarda el secreto de una conexión."""
    return _prefijo(cliente) + conexion.upper().replace("-", "_")


def restaura_secretos(ruta: Path, contenido: bytes | None) -> None:
    """Deja el fichero como estaba (None: no existía)."""
    if contenido is None:
        ruta.unlink(missing_ok=True)
        return
    if ruta.exists() and ruta.read_bytes() == contenido:
        return
    fd, temporal = tempfile.mkstemp(dir=ruta.parent, prefix=".secretos-")  # nace con permisos 600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(contenido)
        os.replace(temporal, ruta)
    finally:
        Path(temporal).unlink(missing_ok=True)


def escribe_secreto(ruta_secretos: str | Path, nombre: str, valor: str) -> None:
    """Pone o cambia una variable sin tocar las demás líneas. Los errores no repiten el valor."""
    ruta, valor = Path(ruta_secretos), valor.strip()
    if not VARIABLE.fullmatch(nombre):
        raise ConfigError("nombre de variable no válido", claro="No se puede guardar el secreto.")
    if not valor or len(valor.splitlines()) != 1 or "\0" in valor:
        claro = "El secreto no puede estar vacío ni tener saltos de línea."
        raise ConfigError(f"{nombre}: el secreto no puede estar vacío ni tener saltos de línea", claro=claro)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(ruta.with_name(ruta.name + ".cerrojo"), os.O_CREAT | os.O_WRONLY, 0o600), "w") as cerrojo:
        fcntl.flock(cerrojo, fcntl.LOCK_EX)
        texto = ruta.read_bytes().decode() if ruta.exists() else ""
        lineas, puesta = [], False
        for linea in texto.split("\n"):
            if not linea.startswith("#") and "=" in linea and linea.split("=", 1)[0].strip() == nombre:
                if not puesta:
                    lineas.append(f"{nombre}={valor}")
                    puesta = True
            else:
                lineas.append(linea)
        if not puesta:
            fin = [""] if lineas[-1] == "" else []
            lineas = [*lineas[: len(lineas) - len(fin)], f"{nombre}={valor}", ""]
        fd, temporal = tempfile.mkstemp(dir=ruta.parent, prefix=".secretos-")  # nace con permisos 600
        try:
            with os.fdopen(fd, "wb") as f:
                f.write("\n".join(lineas).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporal, ruta)
        finally:
            Path(temporal).unlink(missing_ok=True)


def _ident(que: str, valor: str) -> None:
    if not isinstance(valor, str) or not IDENT.fullmatch(valor):
        raise ConfigError(f"identificador de {que} no válido: usa minúsculas, números y guiones")


def _texto(donde: str, v: Any, maximo: int, *, vacio: bool = False) -> str:
    if not isinstance(v, str) or len(v.strip()) > maximo or not (vacio or v.strip()):
        claro = f"El {donde} es obligatorio y admite como mucho {maximo} caracteres."
        raise ConfigError(f"{donde}: se esperaba un texto de como mucho {maximo} caracteres", claro=claro)
    return v.strip()


def _cliente(f: sqlite3.Row) -> dict[str, Any]:
    return {**dict(f), "activo": bool(f["activo"]), "usar_llm": bool(f["usar_llm"]), "avisos": json.loads(f["avisos"])}


def _conexion(f: sqlite3.Row) -> dict[str, Any]:
    return {**dict(f), "activo": bool(f["activo"]), "datos": json.loads(f["datos"])}


def _fila_servicio(f: sqlite3.Row) -> dict[str, Any]:
    return {**dict(f), "activo": bool(f["activo"]), "config": json.loads(f["config"])}


def _destino(datos: Mapping[str, Any]) -> str:
    """Solo esquema y servidor: es lo que interesa en la auditoría."""
    if not datos.get("url"):
        return ""
    p = urlsplit(str(datos["url"]))
    return f", destino={p.scheme}://{p.netloc}"


def _valor(v: Any) -> str:
    """Un valor en una línea de auditoría. Sin «, », que separa un cambio del siguiente."""
    texto = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return texto.replace(", ", "; ") if v not in (None, "") else "(nada)"


def _cambios(antes: Mapping[str, Any], despues: Mapping[str, Any]) -> list[str]:
    """Una entrada «campo=antes → después» por cada campo que cambia."""
    fuera = []
    for k in sorted({*antes, *despues}):
        if antes.get(k) != despues.get(k):
            fuera.append(f"{k}={_valor(antes.get(k))} → {_valor(despues.get(k))}")
    return fuera


def _visibles(datos: Mapping[str, Any]) -> dict[str, Any]:
    """Los datos de una conexión como se apuntan: de la dirección, solo esquema y servidor."""
    fuera = dict(datos)
    if fuera.get("url"):
        partes = urlsplit(str(fuera["url"]))
        fuera["url"] = f"{partes.scheme}://{partes.netloc.rpartition('@')[2]}"
    if fuera.get("ca"):
        fuera["ca"] = os.path.basename(str(fuera["ca"]))
    return fuera


def _canales(avisos: Sequence[Mapping[str, Any]]) -> str:
    return ",".join(str(a.get("tipo")) for a in avisos)


class Inventario:
    def __init__(self, almacen: Almacen, actor: str = "centinela"):
        self.bd, self.actor = almacen, actor

    def _audita(self, accion: str, objeto: str, detalle: str = "") -> None:
        self.bd.audita_admin(self.actor, accion, objeto, detalle)

    def _secretos_en_uso(self, *, sin_avisos_de: str = "", sin_conexion: tuple[str, str] = ("", "")) -> set[str]:
        """Dos identificadores distintos pueden dar el mismo nombre de variable: no se comparte nunca."""
        usados = set()
        for f in self.bd.bd.execute("SELECT cliente, id, secreto_env FROM conexiones"):
            if (f["cliente"], f["id"]) != sin_conexion:
                usados.add(f["secreto_env"])
        for f in self.bd.bd.execute("SELECT avisos FROM clientes WHERE id<>?", (sin_avisos_de,)):
            usados |= {a[k] for a in json.loads(f["avisos"]) for k in ("url_env", "firma_env") if a.get(k)}
        return usados - {""}

    # --- clientes ------------------------------------------------------------------

    def _avisos(self, cliente: str, avisos: Any) -> list[dict[str, Any]]:
        if not isinstance(avisos, Sequence) or isinstance(avisos, str):
            raise ConfigError(
                "avisos: se esperaba una lista", claro="Los canales de aviso no tienen el formato esperado."
            )
        ajenos = self._secretos_en_uso(sin_avisos_de=cliente)
        fuera = []
        for a in avisos:
            a = dict(_claves("avisos", a, {"tipo", "url_env", "firma_env", "ca", "permitir_http"}))
            if a.get("tipo") not in CANALES:
                claro = "El canal de aviso debe ser consola, Teams, Slack o webhook."
                raise ConfigError(f"avisos.tipo: opciones: {', '.join(CANALES)}", claro=claro)
            if a["tipo"] != "consola" and not a.get("url_env"):
                claro = f"Falta la dirección del aviso de {a['tipo']}."
                raise ConfigError(f"al aviso de tipo {a['tipo']} le falta url_env", claro=claro)
            for k in ("url_env", "firma_env"):
                v = a.get(k)
                if v and not (isinstance(v, str) and VARIABLE.fullmatch(v) and v.startswith(_prefijo(cliente))):
                    texto = f"avisos.{k}: el nombre de la variable debe empezar por {_prefijo(cliente)}"
                    raise ConfigError(texto, claro="No se puede guardar el secreto del aviso.")
                if v in ajenos:
                    raise ConfigError(f"avisos.{k}: la variable {v} ya se usa en otro sitio", claro=_REPETIDO)
            fuera.append(a)
        return fuera

    def clientes(self) -> list[dict[str, Any]]:
        return [_cliente(f) for f in self.bd.bd.execute("SELECT * FROM clientes ORDER BY id")]

    def cliente(self, cid: str) -> dict[str, Any]:
        f = self.bd.bd.execute("SELECT * FROM clientes WHERE id=?", (cid,)).fetchone()
        if f is None:
            raise NoExisteError(f"no existe el cliente {cid}")
        return _cliente(f)

    def alta_cliente(
        self,
        cid: str,
        nombre: str,
        *,
        contacto: str = "",
        usar_llm: bool = True,
        avisos: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        _ident("cliente", cid)
        if cid == LOCAL:
            raise ConfigError(f"el cliente «{LOCAL}» está reservado")
        nombre = _texto("nombre", nombre, 100)
        contacto = _texto("contacto", contacto, 200, vacio=True)
        with self.bd.transaccion():
            if self.bd.bd.execute("SELECT 1 FROM clientes WHERE id=?", (cid,)).fetchone():
                raise CentinelaError(f"ya existe el cliente {cid}")
            canales = json.dumps(self._avisos(cid, avisos))
            self.bd.bd.execute(
                "INSERT INTO clientes VALUES (?,?,?,1,?,?,?)",
                (cid, nombre, contacto, int(bool(usar_llm)), canales, int(time.time())),
            )
            detalle = f"nombre={nombre}, usar_llm={bool(usar_llm)}, avisos={_canales(avisos)}"
            self._audita("alta", f"cliente:{cid}", detalle)

    def cambia_cliente(
        self,
        cid: str,
        *,
        nombre: str | None = None,
        contacto: str | None = None,
        usar_llm: bool | None = None,
        avisos: Sequence[Mapping[str, Any]] | None = None,
        activo: bool | None = None,
        nota: str = "",
    ) -> None:
        with self.bd.transaccion():
            c = self.cliente(cid)
            self.bd.bd.execute(
                "UPDATE clientes SET nombre=?, contacto=?, usar_llm=?, avisos=?, activo=? WHERE id=?",
                (
                    c["nombre"] if nombre is None else _texto("nombre", nombre, 100),
                    c["contacto"] if contacto is None else _texto("contacto", contacto, 200, vacio=True),
                    int(c["usar_llm"] if usar_llm is None else bool(usar_llm)),
                    json.dumps(c["avisos"] if avisos is None else self._avisos(cid, avisos)),
                    int(c["activo"] if activo is None else bool(activo)),
                    cid,
                ),
            )
            claves = ("nombre", "contacto", "usar_llm", "activo")
            ahora = self.cliente(cid)
            cambios = _cambios({k: c[k] for k in claves}, {k: ahora[k] for k in claves})
            if avisos is not None:
                cambios.append(f"avisos={_canales(c['avisos']) or '(nada)'} → {_canales(avisos) or '(nada)'}")
            accion = "baja" if activo is False and c["activo"] else "cambio"
            self._audita(accion, f"cliente:{cid}", ", ".join([*cambios, *([nota] if nota else [])]))

    def baja_cliente(self, cid: str) -> None:
        self.cambia_cliente(cid, activo=False)

    # --- conexiones ----------------------------------------------------------------

    def _datos(self, tipo: str, datos: Any) -> dict[str, Any]:
        if tipo not in TIPOS:
            claro = "Elige un tipo de conexión: Cloudflare, Splunk, Cortex XSIAM u OpenSearch."
            raise ConfigError(f"tipo de conexión no válido. Opciones: {', '.join(TIPOS)}", claro=claro)
        d = dict(_claves(f"conexión {tipo}", datos, TIPOS[tipo]))
        if tipo == "fichero":
            _texto("ruta", d.get("ruta"), 500)
        elif tipo != "cloudflare" or "url" in d:
            if not isinstance(d.get("url"), str):
                raise ConfigError(f"a la conexión {tipo} le falta url", claro="Escribe la dirección de la conexión.")
            try:
                valida_url(d["url"], bool(d.get("permitir_http")))
            except ValueError as e:
                claro = "La dirección de la conexión no es válida."
                raise ConfigError(f"a la conexión {tipo} le falta una url válida", claro=claro) from e
        return d

    def _secreto(self, cliente: str, cid: str, tipo: str, con_secreto: bool) -> str:
        if tipo == "fichero" or (tipo not in CON_SECRETO and not con_secreto):
            return ""
        nombre = nombre_secreto(cliente, cid)
        if nombre in self._secretos_en_uso(sin_conexion=(cliente, cid)):
            texto = f"la variable {nombre} ya se usa en otro sitio: elige otro identificador"
            raise ConfigError(texto, claro=_REPETIDO)
        return nombre

    def conexiones(self, cliente: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM conexiones WHERE cliente=? ORDER BY id"
        return [_conexion(f) for f in self.bd.bd.execute(q, (cliente,))]

    def conexion(self, cliente: str, cid: str) -> dict[str, Any]:
        q = "SELECT * FROM conexiones WHERE cliente=? AND id=?"
        f = self.bd.bd.execute(q, (cliente, cid)).fetchone()
        if f is None:
            raise NoExisteError(f"no existe la conexión {cid} del cliente {cliente}")
        return _conexion(f)

    def alta_conexion(
        self, cliente: str, cid: str, tipo: str, datos: Mapping[str, Any], *, con_secreto: bool = True
    ) -> str:
        """Devuelve el nombre de la variable donde hay que guardar el secreto, o «» si no lleva."""
        _ident("conexión", cid)
        d = self._datos(tipo, datos)
        with self.bd.transaccion():
            self.cliente(cliente)
            if self.bd.bd.execute("SELECT 1 FROM conexiones WHERE cliente=? AND id=?", (cliente, cid)).fetchone():
                raise CentinelaError(f"ya existe la conexión {cid}")
            secreto = self._secreto(cliente, cid, tipo, con_secreto)
            self.bd.bd.execute(
                "INSERT INTO conexiones (cliente,id,tipo,datos,secreto_env) VALUES (?,?,?,?,?)",
                (cliente, cid, tipo, json.dumps(d, ensure_ascii=False), secreto),
            )
            self._audita("alta", f"conexion:{cliente}/{cid}", f"tipo={tipo}{_destino(d)}")
        return secreto

    def cambia_conexion(
        self,
        cliente: str,
        cid: str,
        datos: Mapping[str, Any] | None = None,
        *,
        con_secreto: bool | None = None,
        activo: bool | None = None,
        nota: str = "",
    ) -> str:
        """``datos`` sustituye a los anteriores. No deja rotos los servicios que la usan."""
        with self.bd.transaccion():
            c = self.conexion(cliente, cid)
            d = c["datos"] if datos is None else self._datos(c["tipo"], datos)
            quiere = bool(c["secreto_env"]) if con_secreto is None else con_secreto
            secreto = self._secreto(cliente, cid, c["tipo"], quiere)
            vivo = c["activo"] if activo is None else bool(activo)
            self.bd.bd.execute(
                "UPDATE conexiones SET datos=?, secreto_env=?, activo=? WHERE cliente=? AND id=?",
                (json.dumps(d, ensure_ascii=False), secreto, int(vivo), cliente, cid),
            )
            for s in self.servicios(cliente):
                if s["activo"] and cid in (s["config"].get("conexion"), s["config"].get("conexion_waf")):
                    self.construye(cliente, s["id"], s["config"])
            cambiadas = sorted(k for k in {*d, *c["datos"]} if d.get(k) != c["datos"].get(k))
            detalle = ", ".join([
                f"cambian={','.join(cambiadas)}", *_cambios(_visibles(c["datos"]), _visibles(d)),
                *_cambios({"activo": c["activo"]}, {"activo": vivo}), *([nota] if nota else []),
            ]) + _destino(d)  # fmt: skip
            self._audita("baja" if c["activo"] and not vivo else "cambio", f"conexion:{cliente}/{cid}", detalle)
        return secreto

    def baja_conexion(self, cliente: str, cid: str) -> None:
        """Falla si algún servicio activo la usa."""
        self.cambia_conexion(cliente, cid, activo=False)

    # --- servicios -----------------------------------------------------------------

    def _viva(self, cliente: str, cid: Any) -> dict[str, Any]:
        c = self.conexion(cliente, str(cid))
        if not c["activo"]:
            raise ConfigError(f"la conexión {cid} está dada de baja")
        return c

    def construye(self, cliente: str, sid: str, config: Mapping[str, Any]) -> Servicio:
        """El mismo validador que el TOML, más la prueba de que la fuente se puede crear."""
        if not isinstance(config, Mapping):
            claro = "La configuración del servicio no tiene el formato esperado."
            raise ConfigError(f"servicios.{sid}: se esperaba una tabla", claro=claro)
        d = dict(config)
        cid, cid_waf = d.pop("conexion", None), d.pop("conexion_waf", "")
        if not cid:
            claro = "Elige la conexión de donde salen los logs."
            raise ConfigError(f"servicios.{sid}: falta conexion", claro=claro)
        con = self._viva(cliente, cid)
        propia = _claves(f"servicios.{sid}.fuente", d.pop("fuente", {}), CLAVES_FUENTE - SOLO_DE_CONEXION)
        fuente = {"tipo": con["tipo"], **con["datos"], **propia}
        if con["secreto_env"]:
            fuente["secreto_env"] = con["secreto_env"]
        aplicador = APLICADORES.get(str(d.get("waf")))
        secreto_waf = con["secreto_env"] if aplicador and con["tipo"] == aplicador.conexion else ""
        if cid_waf:
            waf = self._viva(cliente, cid_waf)
            if aplicador is None or waf["tipo"] != aplicador.conexion:
                claro = "La conexión para crear reglas solo vale si el WAF es Cloudflare y la conexión también."
                texto = f"servicios.{sid}.conexion_waf: solo vale una conexión y un WAF de Cloudflare"
                raise ConfigError(texto, claro=claro)
            secreto_waf = waf["secreto_env"]
        try:
            s = _servicio(sid, {**d, "fuente": fuente})
            crea_fuente(s.fuente, {con["secreto_env"]: "comprobacion"})  # no abre conexiones
        except (KeyError, TypeError, ValueError, AttributeError, OSError) as e:
            claro = "Hay valores no válidos en la configuración del servicio."
            raise ConfigError(f"servicios.{sid}: hay valores no válidos", claro=claro) from e
        return replace(
            s,
            nombre=f"{cliente}/{sid}",
            cliente=cliente,
            secreto_waf_env=secreto_waf,
        )

    def servicios(self, cliente: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM servicios WHERE cliente=? ORDER BY id"
        return [_fila_servicio(f) for f in self.bd.bd.execute(q, (cliente,))]

    def servicio(self, cliente: str, sid: str) -> dict[str, Any]:
        f = self.bd.bd.execute("SELECT * FROM servicios WHERE cliente=? AND id=?", (cliente, sid)).fetchone()
        if f is None:
            raise NoExisteError(f"no existe el servicio {cliente}/{sid}")
        return _fila_servicio(f)

    def alta_servicio(self, cliente: str, sid: str, config: Mapping[str, Any]) -> Servicio:
        """``config`` es como una tabla [servicios.x] del TOML, con ``conexion`` en lugar de la dirección."""
        _ident("servicio", sid)
        with self.bd.transaccion():
            self.cliente(cliente)
            if self.bd.bd.execute("SELECT 1 FROM servicios WHERE cliente=? AND id=?", (cliente, sid)).fetchone():
                raise CentinelaError(f"ya existe el servicio {cliente}/{sid}")
            s = self.construye(cliente, sid, config)
            self.bd.bd.execute(
                "INSERT INTO servicios VALUES (?,?,?,1,?)",
                (cliente, sid, json.dumps(dict(config), ensure_ascii=False), int(time.time())),
            )
            detalle = f"waf={s.waf}, conexion={config.get('conexion')}"
            self._audita("alta", f"servicio:{cliente}/{sid}", detalle)
        return s

    def cambia_servicio(
        self, cliente: str, sid: str, cambios: Mapping[str, Any] | None = None, *, activo: bool | None = None
    ) -> None:
        """Cambia las claves indicadas; con valor None se quitan. La baja no exige que sea válido."""
        with self.bd.transaccion():
            actual = self.servicio(cliente, sid)
            config = {**actual["config"], **(cambios or {})}
            config = {k: v for k, v in config.items() if v is not None}
            vivo = actual["activo"] if activo is None else bool(activo)
            if vivo or cambios:
                self.construye(cliente, sid, config)
            self.bd.bd.execute(
                "UPDATE servicios SET config=?, activo=? WHERE cliente=? AND id=?",
                (json.dumps(config, ensure_ascii=False), int(vivo), cliente, sid),
            )
            accion = "baja" if actual["activo"] and not vivo else "cambio"
            detalle = ", ".join([
                f"cambian={','.join(sorted(cambios or {}))}", *_cambios(actual["config"], config),
                *_cambios({"activo": actual["activo"]}, {"activo": vivo}),
            ])  # fmt: skip
            self._audita(accion, f"servicio:{cliente}/{sid}", detalle)

    def baja_servicio(self, cliente: str, sid: str) -> None:
        self.cambia_servicio(cliente, sid, activo=False)


def config_soc(base: Config, almacen: Almacen) -> Config:
    """La configuración general más el inventario activo. Un servicio roto se aparta, no tumba el resto."""
    inv = Inventario(almacen)
    servicios: dict[str, Servicio] = {}
    avisos: dict[str, list[dict[str, Any]]] = {}
    errores: dict[str, str] = {}
    for c in inv.clientes():
        if not c["activo"]:
            continue
        avisos[c["id"]] = c["avisos"]
        for fila in inv.servicios(c["id"]):
            if not fila["activo"]:
                continue
            nombre = f"{c['id']}/{fila['id']}"
            try:
                s = inv.construye(c["id"], fila["id"], fila["config"])
            except CentinelaError as e:
                errores[nombre] = en_claro(e)
                log.error("%s: no se puede vigilar: %s", nombre, e)
                continue
            servicios[nombre] = replace(s, usar_llm=c["usar_llm"])
    return replace(base, soc=True, servicios=servicios, avisos_clientes=avisos, errores=errores)
