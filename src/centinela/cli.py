"""Línea de órdenes."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import tempfile
import threading
import time
import tomllib
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from centinela import __version__
from centinela.acceso import ROLES, Acceso
from centinela.almacen import ESTADOS, Almacen
from centinela.compiladores import CONDICIONES
from centinela.config import Config, Servicio, carga, interpreta, lee_secretos
from centinela.errores import CentinelaError, ConfigError
from centinela.inventario import Inventario, config_soc
from centinela.motor import Resultado, Salto
from centinela.servicio import Centinela

log = logging.getLogger("centinela")


class _FormatoJson(logging.Formatter):
    def format(self, r: logging.LogRecord) -> str:
        d = {
            "fecha": datetime.fromtimestamp(r.created, UTC).isoformat(),
            "nivel": r.levelname,
            "mensaje": r.getMessage(),
        }
        if r.exc_info:
            d["error"] = self.formatException(r.exc_info)
        return json.dumps(d, ensure_ascii=False)


def _fecha(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%d/%m/%Y %H:%M UTC")


def _servicios(cfg: Config, nombre: str | None) -> list[Servicio]:
    if nombre is None:
        return list(cfg.servicios.values())
    if nombre not in cfg.servicios:
        raise ConfigError(f"no existe el servicio {nombre}")
    return [cfg.servicios[nombre]]


def _comprueba_servicio(c: Centinela, s: Servicio, ahora: int) -> None:
    v = c.lee_ventana(s, s.corte(ahora) - s.ventana_minutos * 60)
    faltan = [f"{x['campo']} ({x['porcentaje']:.0f} %)" for x in c.campos_ausentes(s, v)]
    if faltan:
        print(f"{s.nombre}: campos que no vienen en los registros: {', '.join(faltan)}.")
    if not v.validos:
        raise CentinelaError("la consulta funciona, pero la última ventana no tiene registros")
    print(f"{s.nombre}: {v.validos} peticiones, {v.invalidos} ilegibles, "
          f"{100 * v.sin_ja4 / v.validos:.0f} % sin JA4, {100 * v.sin_asn / v.validos:.0f} % sin ASN. "
          f"Destino: {s.waf} ({', '.join(s.admitidas)}).")  # fmt: skip


def _comprueba_llm(c: Centinela) -> None:
    if c.llm:
        prueba = Resultado(
            "", [Salto("asn", 64505, 0.001, 0.3, 1.1)], {"sondeo": True, "errores": True},
            {"peticiones": 900, "clientes": 2, "pct_4xx": 85.0},
        )  # fmt: skip
        o = c.llm.opina(prueba)
        print(f"LLM: {o.veredicto}. {o.explicacion}")


def _comprobar(c: Centinela, a: argparse.Namespace) -> int:
    """Prueba todo aunque algo falle, para ver de una vez qué hay que arreglar."""
    ahora, mal = int(time.time()), len(c.cfg.errores)
    pruebas = [(s.nombre, partial(_comprueba_servicio, c, s, ahora)) for s in c.cfg.servicios.values()]
    for nombre, prueba in [*pruebas, ("LLM", partial(_comprueba_llm, c))]:
        try:
            prueba()
        except CentinelaError as e:
            mal += 1
            print(f"{nombre}: MAL, {e}")
        except Exception as e:  # sin el mensaje: puede llevar dentro un secreto
            mal += 1
            print(f"{nombre}: MAL, fallo inesperado ({type(e).__name__})")
    for nombre, error in c.cfg.errores.items():
        print(f"{nombre}: MAL, {error}")
    if mal:
        return 1
    print("Todo listo.")
    return 0


def _rellena(c: Centinela) -> int:
    """Tras una parada larga, el hueco se carga como histórico antes de analizar nada. Devuelve los fallos."""
    fallos = 0
    for s in c.cfg.servicios.values():
        try:
            c.rellena(s, int(time.time()))
        except CentinelaError as e:
            fallos += 1
            log.error("%s: no se ha podido rellenar el hueco del histórico: %s", s.nombre, e)
    return fallos


def _ejecutar(c: Centinela, a: argparse.Namespace) -> int:
    c.trabajadores = c.cfg.trabajadores
    try:
        return _pasadas(c, a)
    finally:
        c.detiene()


def _pasadas(c: Centinela, a: argparse.Namespace) -> int:
    if not a.bucle:
        fallos = _rellena(c)
        return 1 if c.ciclo() or fallos or c.cfg.errores else 0
    para = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: para.set())
    log.info("en marcha con %d servicios", len(c.cfg.servicios))
    c.parar = para.is_set
    _rellena(c)
    while not para.is_set():
        try:
            if c.cfg.soc:
                _recarga(c, a)
            c.ciclo()
        except Exception:  # el bucle sobrevive, y «salud» avisa si deja de avanzar
            log.exception("ciclo fallido")
        para.wait(60)
    log.info("parada ordenada")
    return 0


def _recarga(c: Centinela, a: argparse.Namespace) -> None:
    """Recoge las altas, las bajas y los secretos nuevos sin reiniciar."""
    cfg, entorno = config_soc(a.base, c.bd), lee_secretos(a.config)
    if cfg != c.cfg or entorno != c.entorno:
        c.recarga(cfg, entorno)


def _salud(c: Centinela, a: argparse.Namespace) -> int:
    ahora, mal = int(time.time()), 0
    for s in c.cfg.servicios.values():
        ultima = c.bd.ultima_ventana(s.nombre)
        limite = (3 * s.ventana_minutos + s.retraso_minutos) * 60
        atraso = None if ultima is None else ahora - ultima - s.ventana_minutos * 60
        bien = atraso is not None and atraso <= limite
        mal += not bien
        texto = "sin ventanas procesadas" if atraso is None else f"{atraso // 60} min de atraso"
        print(f"{s.nombre}: {'bien' if bien else 'MAL'}, {texto}")
    for nombre, error in c.cfg.errores.items():
        print(f"{nombre}: MAL, {error}")
    return 1 if mal or c.cfg.errores else 0


def _propuestas(c: Centinela, a: argparse.Namespace) -> int:
    lista = c.bd.propuestas(a.servicio, a.estado)
    for p in lista:
        print(f"{p['id']}  {_fecha(p['ventana'])}  {p['servicio']}  {p['estado']}  x{p['veces']}  "
              f"{p['regla'] or 'sin regla: ' + p['datos']['motivo']}")  # fmt: skip
    if not lista:
        print("No hay propuestas.")
    return 0


def _ver(c: Centinela, a: argparse.Namespace) -> int:
    p = c.bd.propuesta(a.id)
    regla = c.compila(p, a.waf)
    if a.solo_regla:
        if not regla:
            raise CentinelaError("esta alerta no tiene regla")
        print(regla.cuerpo)
        return 0
    from centinela.avisos import Consola

    Consola().envia(p, regla)
    for x in c.bd.auditoria(a.id):
        print(f"{_fecha(x['fecha'])}  {x['persona']}: {x['accion']}. {x['motivo']}")
    return 0


def _firmante(c: Centinela, persona: str, cliente: str) -> None:
    """En modo SOC la auditoría lleva usuarios de verdad, no un texto libre."""
    if c.cfg.soc and not Acceso(c.bd).usuario(persona).puede("decidir", cliente):
        raise ConfigError(f"{persona} no puede decidir sobre {cliente}")


def _revisar(accion: str, hecho: str) -> Any:
    def hace(c: Centinela, a: argparse.Namespace) -> int:
        if c.cfg.soc:
            _firmante(c, a.persona, c.bd.propuesta(a.id)["cliente"])
        accion_real = "aplicar" if accion == "aprobar" and a.aplicar else accion
        caduca = c.resuelve(a.id, accion_real, a.persona, a.motivo, getattr(a, "horas", None))
        print(f"{a.id}: {hecho}" + (f" hasta el {_fecha(caduca)}" if caduca else ""))
        return 0

    return hace


def _informe(c: Centinela, a: argparse.Namespace) -> int:
    for s in _servicios(c.cfg, a.servicio):
        ps = [p for p in c.bd.propuestas(s.nombre) if p["regla"]]
        n = Counter(p["estado"] for p in ps)
        buenas = n["aprobada"] + n["caducada"] + n["confirmada_fuera"]
        malas = n["rechazada"] + n["legitimo"]
        acierto = f"{100 * buenas / (buenas + malas):.0f} %" if buenas + malas else "sin datos"
        print(f"{s.nombre}: {len(ps)} reglas propuestas, {n['pendiente']} pendientes, {buenas} aprobadas, "
              f"{malas} rechazadas o legítimas. Acierto: {acierto}.")  # fmt: skip
    return 0


def _rutas(c: Centinela, a: argparse.Namespace) -> int:
    """Sugiere prefijos a partir de rutas que han respondido bien."""
    (s,) = _servicios(c.cfg, a.servicio)
    v = c.lee_ventana(s, s.corte(int(time.time())) - s.ventana_minutos * 60)
    n: Counter[str] = Counter()
    for f in v.filas:
        if not f[6]:
            n["/" + f[11].strip("/").split("/")[0]] += f[5]
    for prefijo, k in n.most_common(30):
        if prefijo != "/" and k >= 0.005 * v.validos:
            print(f"{100 * k / v.validos:5.1f} %  {prefijo}")
    return 0


def _cargar(c: Centinela, a: argparse.Namespace) -> int:
    for s in _servicios(c.cfg, a.servicio):
        print(f"{s.nombre}: {c.carga_historico(s, a.dias or s.dias_base)} ventanas nuevas")
    return 0


def _despliegue(c: Centinela, a: argparse.Namespace) -> int:
    (s,) = _servicios(c.cfg, a.servicio)
    _firmante(c, a.persona, s.cliente)
    ahora = int(time.time())
    # se cubre también la ventana en curso y las que aún no se han leído
    desde = ahora - (s.ventana_minutos + s.retraso_minutos) * 60
    c.bd.abre_despliegue(s.nombre, desde, ahora + a.horas * 3600, a.persona, a.motivo)
    print(f"{s.nombre}: sin reglas nuevas hasta el {_fecha(ahora + a.horas * 3600)}. Las alertas siguen activas.")
    return 0


def _demo(a: argparse.Namespace) -> int:
    from centinela.simulador import RUTAS, SENSIBLES, semana, ventana

    ahora = int(time.time()) // 600 * 600
    print("Generando una semana de tráfico simulado y un escáner en los últimos diez minutos...")
    with tempfile.TemporaryDirectory() as d:
        fichero = Path(d) / "trafico.jsonl"
        actual = ahora - 600
        with fichero.open("w") as f:
            for t, e in [*semana(1, actual), *((actual, e) for e in ventana("escaner", 7))]:
                f.write(json.dumps({"tiempo": t, **{k: v for k, v in e.items() if k != "hostil"}}) + "\n")
        cfg = interpreta({"base_datos": f"{d}/demo.db", "servicios": {"tienda": {
            "waf": a.waf, "rutas": RUTAS, "rutas_sensibles": SENSIBLES, "retraso_minutos": 0,
            "fuente": {"tipo": "fichero", "ruta": str(fichero)}}}})  # fmt: skip
        c = Centinela(cfg, {})
        s = cfg.servicios["tienda"]
        _carga_de_golpe(c, s, actual)
        c.procesa(s, actual)
        c.avisa()
        c.bd.cierra()
    return 0


def _carga_de_golpe(c: Centinela, s: Servicio, hasta: int) -> None:
    """Lee el fichero una sola vez. Con un SIEM se usa «cargar», ventana a ventana."""
    from centinela.fuentes import renombra
    from centinela.modelo import ConstructorVentana, Normalizador

    norm = Normalizador(s.rutas, s.tokens_ua)
    ventanas: dict[int, ConstructorVentana] = {}
    for reg in c.fuente(s).lee(0, hasta):
        ventanas.setdefault(reg["tiempo"], ConstructorVentana(norm)).agrega(renombra(reg, s.campos))
    with c.bd.transaccion():
        for inicio, v in ventanas.items():
            c.bd.guarda_ventana(s.nombre, inicio, v.trafico().agrega(), "historico", norm.huella)


def _evaluar(a: argparse.Namespace) -> int:
    from centinela.evaluacion import evalua

    print(json.dumps(evalua(a.waf, a.repeticiones, a.semilla), indent=2, ensure_ascii=False))
    return 0


def _es_soc(ruta: Path) -> bool:
    try:
        return bool(tomllib.loads(ruta.read_text(encoding="utf-8")).get("modo") == "soc")
    except (OSError, ValueError):
        return False  # si no se puede leer, ya lo explicará el panel


def _panel(a: argparse.Namespace) -> int:
    from centinela.panel import sirve

    if not a.demo and _es_soc(Path(a.config)):  # guardar en el asistente pisaría la configuración del SOC
        raise ConfigError("el panel es del modo local y esta configuración es del modo SOC")
    return sirve(Path(a.config), a.puerto, demo=a.demo, abrir=not a.no_abrir)


def _servidor(a: argparse.Namespace) -> int:
    from centinela.servidor import sirve

    return sirve(
        Path(a.config), a.escucha, cert=a.cert, clave=a.clave, nombres=a.nombre or [],
        detras_de_proxy=a.detras_de_proxy, demo=a.demo,
    )  # fmt: skip


# --- órdenes que solo necesitan la base de datos -----------------------------------


def _solo_soc(cfg: Config) -> None:
    if not cfg.soc:
        raise ConfigError('esta orden es del modo SOC: pon modo = "soc" en la configuración')


def _clientes(cfg: Config, bd: Almacen, a: argparse.Namespace) -> int:
    _solo_soc(cfg)
    inv = Inventario(bd, "consola")
    if a.accion == "alta":
        inv.alta_cliente(a.id, a.nombre, contacto=a.contacto, usar_llm=not a.sin_llm)
        print(f"{a.id}: dado de alta")
    elif a.accion == "baja":
        inv.baja_cliente(a.id)
        print(f"{a.id}: dado de baja. El histórico y la auditoría se conservan.")
    else:
        lista = inv.clientes()
        for x in lista:
            activos = sum(s["activo"] for s in inv.servicios(x["id"]))
            estado = "activo" if x["activo"] else "de baja"
            print(
                f"{x['id']}  {x['nombre']}  {estado}  {activos} servicios  {'con' if x['usar_llm'] else 'sin'} modelo"
            )
        if not lista:
            print("No hay clientes.")
    return 0


def _pide_clave() -> str:
    clave = getpass.getpass("Clave: ")
    if clave != getpass.getpass("Repite la clave: "):
        raise ConfigError("las claves no coinciden")
    return clave


def _usuarios(cfg: Config, bd: Almacen, a: argparse.Namespace) -> int:
    _solo_soc(cfg)
    acceso = Acceso(bd, "consola")
    if a.accion == "alta":
        clientes = [x.strip() for x in a.clientes.split(",") if x.strip()]
        acceso.alta_usuario(a.nombre, _pide_clave(), a.rol, clientes)
        print(f"{a.nombre}: dado de alta")
    elif a.accion == "clave":
        acceso.usuario(a.nombre)
        acceso.cambia_clave(a.nombre, _pide_clave())
        print(f"{a.nombre}: clave cambiada y sesiones cerradas")
    elif a.accion == "baja":
        acceso.desactiva(a.nombre)
        print(f"{a.nombre}: dado de baja")
    else:
        lista = acceso.usuarios()
        for u in lista:
            suyos = "todos" if u.rol == "admin" else ",".join(u.clientes) or "ninguno"
            print(f"{u.nombre}  {u.rol}  clientes: {suyos}  {'activo' if u.activo else 'de baja'}")
        if not lista:
            print("No hay usuarios.")
    return 0


def _copia(cfg: Config, bd: Almacen, a: argparse.Namespace) -> int:
    bd.copia(a.destino)
    print(f"Copiada en {a.destino}. Los secretos no van dentro: guarda secretos.env aparte.")
    return 0


def _desde(texto: str) -> int:
    try:
        t = datetime.fromisoformat(texto)
    except ValueError as e:
        raise ConfigError("--desde: usa AAAA-MM-DD o una fecha ISO 8601") from e
    return int((t if t.tzinfo else t.replace(tzinfo=UTC)).timestamp())


def _exportar(cfg: Config, bd: Almacen, a: argparse.Namespace) -> int:
    """Una línea por propuesta creada y otra por decisión tomada desde la fecha. Fechas en segundos UTC."""
    desde, clientes = _desde(a.desde), None if a.cliente is None else [a.cliente]
    campos = ("id", "cliente", "servicio", "ventana", "creada", "ultima", "veces", "decision", "estado", "prioridad",
              "asignada", "caduca", "datos")  # fmt: skip
    for p in reversed(bd.propuestas(clientes=clientes)):
        if p["creada"] >= desde:
            fila = {"tipo": "propuesta", **{k: p[k] for k in campos}}
            fila |= {"regla": p["regla"].dic() if p["regla"] else None, "aplicada": bool(p["aplicada"])}
            fila["aplicada_manual"] = bool((p["aplicada"] or {}).get("manual"))
            print(json.dumps(fila, ensure_ascii=False))
    for x in bd.historial(clientes, desde):
        fila = {"tipo": "decision", **{k: x[k] for k in ("propuesta", "cliente", "servicio", "fecha", "persona")}}
        print(json.dumps(fila | {"accion": x["accion"], "motivo": x["motivo"]}, ensure_ascii=False))
    return 0


def _analizador() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="centinela", description="Propone reglas de WAF a partir de los logs del SIEM.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("-c", "--config", default=os.environ.get("CENTINELA_CONFIG", "centinela.toml"))
    p.add_argument("--log-json", action="store_true", help="registros en JSON")
    p.add_argument("-v", "--detalle", action="store_true")
    sub = p.add_subparsers(dest="orden", required=True)

    def orden(
        nombre: str, funcion: Any, ayuda: str, *, con_config: bool = True, solo_bd: bool = False
    ) -> argparse.ArgumentParser:
        q = sub.add_parser(nombre, help=ayuda, description=ayuda)
        q.set_defaults(funcion=funcion, con_config=con_config, solo_bd=solo_bd)
        return q

    q = orden("demo", _demo, "ejemplo completo con tráfico simulado, sin configurar nada", con_config=False)
    q.add_argument("--waf", choices=CONDICIONES, default="cloudflare")
    q = orden("evaluar", _evaluar, "mide el motor contra escenarios simulados", con_config=False)
    q.add_argument("--waf", choices=CONDICIONES, default="cloudflare")
    q.add_argument("--repeticiones", type=int, default=60)
    q.add_argument("--semilla", type=int, default=900_000)
    q = orden("panel", _panel, "asistente y panel web en este equipo: elige SIEM, WAF, dominios y modelo")
    q.add_argument("--puerto", type=int, default=8765)
    q.add_argument("--demo", action="store_true", help="con una cuenta y un tráfico simulados")
    q.add_argument("--no-abrir", action="store_true", help="no abre el navegador")
    q = orden("servidor", _servidor, "modo SOC: web y API para varios clientes y analistas")
    q.add_argument("--escucha", default="127.0.0.1:8765", metavar="DIRECCIÓN:PUERTO")
    q.add_argument("--cert", help="certificado TLS en PEM")
    q.add_argument("--clave", help="clave privada del certificado")
    q.add_argument("--nombre", action="append", help="nombre con el que se entra; se puede repetir")
    q.add_argument("--detras-de-proxy", action="store_true", help="el TLS lo pone un proxy inverso")
    q.add_argument("--demo", action="store_true", help="con dos clientes y una cuenta simulados")
    orden("comprobar", _comprobar, "valida la configuración y prueba el SIEM y el LLM")
    q = orden("cargar", _cargar, "carga el histórico desde el SIEM sin generar alertas")
    q.add_argument("--servicio")
    q.add_argument("--dias", type=int, choices=range(1, 61), metavar="1-60")
    q = orden("ejecutar", _ejecutar, "procesa las ventanas pendientes y avisa")
    q.add_argument("--bucle", action="store_true", help="no termina: revisa cada minuto si hay ventana nueva")
    orden("salud", _salud, "termina con error si algún servicio va atrasado")
    q = orden("propuestas", _propuestas, "lista las propuestas")
    q.add_argument("--servicio")
    q.add_argument("--estado", choices=ESTADOS)
    q = orden("ver", _ver, "muestra una propuesta con su regla y su historial")
    q.add_argument("id")
    q.add_argument("--waf", choices=CONDICIONES, help="traducir a otro WAF")
    q.add_argument("--solo-regla", action="store_true", help="solo la regla, para copiarla o encadenarla")
    for nombre, accion, hecho, ayuda in (
        ("aprobar", "aprobar", "aprobada", "aprueba una regla con fecha de caducidad"),
        ("rechazar", "rechazar", "rechazada", "descarta una propuesta y devuelve su tráfico a la línea base"),
        ("legitimo", "legitimo", "legítimo", "era tráfico legítimo: cierra la alerta y vuelve a la línea base"),
        ("confirmada-fuera", "confirmada_fuera", "ataque gestionado fuera", "era un ataque y ya se ha gestionado"),
        ("marcar-aplicada", "marcar_aplicada", "marcada como aplicada", "la regla aprobada ya está puesta a mano"),
        ("marcar-retirada", "marcar_retirada", "marcada como retirada", "la regla puesta a mano ya se ha quitado"),
    ):
        q = orden(nombre, _revisar(accion, hecho), ayuda)
        q.add_argument("id")
        q.add_argument("--persona", required=True)
        q.add_argument("--motivo", required=True)
        if accion == "aprobar":
            q.add_argument("--horas", type=int, choices=range(1, 721), metavar="1-720")
            q.add_argument("--aplicar", action="store_true", help="crea además la regla en Cloudflare")
    q = orden("despliegue", _despliegue, "avisa de un cambio de versión: habrá alertas, pero no reglas")
    q.add_argument("--servicio", required=True)
    q.add_argument("--horas", type=int, choices=range(1, 169), metavar="1-168", default=4)
    q.add_argument("--persona", required=True)
    q.add_argument("--motivo", required=True)
    q = orden("informe", _informe, "acierto según las revisiones del equipo")
    q.add_argument("--servicio")
    q = orden("rutas", _rutas, "sugiere prefijos de ruta a partir de la última ventana")
    q.add_argument("--servicio", required=True)

    q = orden("clientes", _clientes, "modo SOC: alta, baja y lista de clientes", solo_bd=True)
    acciones = q.add_subparsers(dest="accion")
    x = acciones.add_parser("alta", help="da de alta un cliente")
    x.add_argument("id")
    x.add_argument("--nombre", required=True)
    x.add_argument("--contacto", default="")
    x.add_argument("--sin-llm", action="store_true", help="su tráfico no se resume para ningún modelo")
    acciones.add_parser("baja", help="deja de vigilar un cliente, sin borrar nada").add_argument("id")
    acciones.add_parser("lista", help="lista los clientes")

    q = orden("usuarios", _usuarios, "modo SOC: alta, clave, baja y lista de usuarios", solo_bd=True)
    acciones = q.add_subparsers(dest="accion")
    x = acciones.add_parser("alta", help="da de alta un usuario; la clave se pide por teclado")
    x.add_argument("nombre")
    x.add_argument("--rol", required=True, choices=ROLES)
    x.add_argument("--clientes", default="", help="separados por comas")
    acciones.add_parser("clave", help="cambia la clave").add_argument("nombre")
    acciones.add_parser("baja", help="desactiva un usuario").add_argument("nombre")
    acciones.add_parser("lista", help="lista los usuarios")

    q = orden("copia", _copia, "copia la base de datos en caliente", solo_bd=True)
    q.add_argument("destino")
    q = orden("exportar", _exportar, "propuestas y decisiones en JSON por líneas, para el SIEM", solo_bd=True)
    q.add_argument("--desde", required=True, metavar="FECHA")
    q.add_argument("--cliente")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    a = _analizador().parse_args(argv)
    manejador = logging.StreamHandler(sys.stderr)
    manejador.setFormatter(_FormatoJson() if a.log_json else logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.DEBUG if a.detalle else logging.INFO, handlers=[manejador], force=True)
    try:
        if not a.con_config:
            return int(a.funcion(a))
        if a.orden in ("panel", "servidor"):
            return int(a.funcion(a))
        entorno = lee_secretos(a.config)
        a.base = carga(a.config, entorno)
        bd = Almacen(a.base.base_datos)
        try:
            if a.solo_bd:
                return int(a.funcion(a.base, bd, a))
            cfg = config_soc(a.base, bd) if a.base.soc else a.base
            return int(a.funcion(Centinela(cfg, entorno, almacen=bd), a))
        finally:
            bd.cierra()
    except CentinelaError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
