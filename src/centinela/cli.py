"""Línea de órdenes."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from centinela import __version__
from centinela.almacen import APROBADA, RECHAZADA
from centinela.compiladores import CONDICIONES
from centinela.config import Config, Servicio, carga, interpreta, lee_secretos
from centinela.errores import CentinelaError, ConfigError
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


def _comprobar(c: Centinela, a: argparse.Namespace) -> int:
    ahora = int(time.time())
    for s in c.cfg.servicios.values():
        paso = s.ventana_minutos * 60
        inicio = (ahora - s.retraso_minutos * 60) // paso * paso - paso
        v = c.lee_ventana(s, inicio)
        if not v.validos:
            raise CentinelaError(f"{s.nombre}: la consulta funciona, pero la última ventana no tiene registros")
        print(f"{s.nombre}: {v.validos} peticiones, {v.invalidos} ilegibles, "
              f"{100 * v.sin_ja4 / v.validos:.0f} % sin JA4, {100 * v.sin_asn / v.validos:.0f} % sin ASN. "
              f"Destino: {s.waf} ({', '.join(s.admitidas)}).")  # fmt: skip
    if c.llm:
        prueba = Resultado(
            "", [Salto("asn", 64505, 0.001, 0.3, 1.1)], {"sondeo": True, "errores": True},
            {"peticiones": 900, "clientes": 2, "pct_4xx": 85.0},
        )  # fmt: skip
        o = c.llm.opina(prueba)
        print(f"LLM: {o.veredicto}. {o.explicacion}")
    print("Todo listo.")
    return 0


def _ejecutar(c: Centinela, a: argparse.Namespace) -> int:
    if not a.bucle:
        return 1 if c.ciclo() else 0
    para = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: para.set())
    log.info("en marcha con %d servicios", len(c.cfg.servicios))
    while not para.is_set():
        try:
            c.ciclo()
        except Exception:  # el bucle sobrevive, y «salud» avisa si deja de avanzar
            log.exception("ciclo fallido")
        para.wait(60)
    log.info("parada ordenada")
    return 0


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
    return 1 if mal else 0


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


def _revisar(estado: str) -> Any:
    def hace(c: Centinela, a: argparse.Namespace) -> int:
        caduca = None
        if estado == APROBADA:
            caduca = c.aprueba(a.id, a.persona, a.motivo, a.horas, aplicar=a.aplicar)
        else:
            c.bd.revisa(a.id, estado, a.persona, a.motivo)
            c.retira_vencidas()
        print(f"{a.id}: {estado}" + (f" hasta el {_fecha(caduca)}" if caduca else ""))
        return 0

    return hace


def _informe(c: Centinela, a: argparse.Namespace) -> int:
    for s in _servicios(c.cfg, a.servicio):
        ps = [p for p in c.bd.propuestas(s.nombre) if p["regla"]]
        n = Counter(p["estado"] for p in ps)
        buenas, malas = n["aprobada"] + n["caducada"], n["rechazada"]
        acierto = f"{100 * buenas / (buenas + malas):.0f} %" if buenas + malas else "sin datos"
        print(f"{s.nombre}: {len(ps)} reglas propuestas, {n['pendiente']} pendientes, {buenas} aprobadas, "
              f"{malas} rechazadas. Acierto: {acierto}.")  # fmt: skip
    return 0


def _rutas(c: Centinela, a: argparse.Namespace) -> int:
    """Sugiere prefijos a partir de rutas que han respondido bien."""
    (s,) = _servicios(c.cfg, a.servicio)
    paso = s.ventana_minutos * 60
    fin = (int(time.time()) - s.retraso_minutos * 60) // paso * paso
    v = c.lee_ventana(s, fin - paso)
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
            c.bd.guarda_ventana(s.nombre, inicio, v.trafico().agrega(), "historico")


def _evaluar(a: argparse.Namespace) -> int:
    from centinela.evaluacion import evalua

    print(json.dumps(evalua(a.waf, a.repeticiones, a.semilla), indent=2, ensure_ascii=False))
    return 0


def _panel(a: argparse.Namespace) -> int:
    from centinela.panel import sirve

    return sirve(Path(a.config), a.puerto, demo=a.demo, abrir=not a.no_abrir)


def _analizador() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="centinela", description="Propone reglas de WAF a partir de los logs del SIEM.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("-c", "--config", default=os.environ.get("CENTINELA_CONFIG", "centinela.toml"))
    p.add_argument("--log-json", action="store_true", help="registros en JSON")
    p.add_argument("-v", "--detalle", action="store_true")
    sub = p.add_subparsers(dest="orden", required=True)

    def orden(nombre: str, funcion: Any, ayuda: str, *, con_config: bool = True) -> argparse.ArgumentParser:
        q = sub.add_parser(nombre, help=ayuda, description=ayuda)
        q.set_defaults(funcion=funcion, con_config=con_config)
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
    orden("comprobar", _comprobar, "valida la configuración y prueba el SIEM y el LLM")
    q = orden("cargar", _cargar, "carga el histórico desde el SIEM sin generar alertas")
    q.add_argument("--servicio")
    q.add_argument("--dias", type=int, choices=range(1, 61), metavar="1-60")
    q = orden("ejecutar", _ejecutar, "procesa las ventanas pendientes y avisa")
    q.add_argument("--bucle", action="store_true", help="no termina: revisa cada minuto si hay ventana nueva")
    orden("salud", _salud, "termina con error si algún servicio va atrasado")
    q = orden("propuestas", _propuestas, "lista las propuestas")
    q.add_argument("--servicio")
    q.add_argument("--estado", choices=("pendiente", "aprobada", "rechazada", "caducada"))
    q = orden("ver", _ver, "muestra una propuesta con su regla y su historial")
    q.add_argument("id")
    q.add_argument("--waf", choices=CONDICIONES, help="traducir a otro WAF")
    q.add_argument("--solo-regla", action="store_true", help="solo la regla, para copiarla o encadenarla")
    for nombre, estado, ayuda in (
        ("aprobar", APROBADA, "aprueba una regla con fecha de caducidad"),
        ("rechazar", RECHAZADA, "descarta una propuesta y devuelve su tráfico a la línea base"),
    ):
        q = orden(nombre, _revisar(estado), ayuda)
        q.add_argument("id")
        q.add_argument("--persona", required=True)
        q.add_argument("--motivo", required=True)
        if estado == APROBADA:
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
    return p


def main(argv: Sequence[str] | None = None) -> int:
    a = _analizador().parse_args(argv)
    manejador = logging.StreamHandler(sys.stderr)
    manejador.setFormatter(_FormatoJson() if a.log_json else logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.DEBUG if a.detalle else logging.INFO, handlers=[manejador], force=True)
    try:
        if not a.con_config:
            return int(a.funcion(a))
        if a.orden == "panel":
            return _panel(a)
        entorno = lee_secretos(a.config)
        c = Centinela(carga(a.config, entorno), entorno)
        try:
            return int(a.funcion(c, a))
        finally:
            c.bd.cierra()
    except CentinelaError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
