"""El ciclo completo: leer la ventana, decidir, guardar y avisar."""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
import traceback
from collections import Counter
from collections.abc import Callable, Container, Iterable, Mapping
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict
from datetime import UTC, datetime
from functools import partial
from typing import Any

import numpy as np

from centinela import motor
from centinela.acceso import Usuario
from centinela.almacen import (
    APROBADA,
    CADUCADA,
    CONFIRMADA_FUERA,
    DIA,
    ILEGIBLE,
    LEGITIMO,
    PENDIENTE,
    RECHAZADA,
    Almacen,
)
from centinela.aplicadores import APLICADORES, Aplicador
from centinela.avisos import Canal, Consola, crea_canales
from centinela.cerrojos import Cerrojos
from centinela.compiladores import BLOQUEOS, VISIBLES, ReglaCompilada, accion_de, compila
from centinela.config import Config, Servicio
from centinela.errores import (
    CentinelaError,
    ConfigError,
    FuenteError,
    NoExisteError,
    PermisoError,
    ServicioExternoError,
    VentanaError,
    en_claro,
)
from centinela.fuentes import Fuente, crea_fuente, renombra
from centinela.http import configura_proxy
from centinela.llm import LLM
from centinela.modelo import CAMPOS_EVENTO, OBLIGATORIOS, ConstructorVentana, Normalizador, Regla, Trafico
from centinela.motor import Resultado, analiza
from centinela.redes import enmascara, red_de
from centinela.reenvio import Reenvio

log = logging.getLogger("centinela")
MAX_INVALIDOS = 0.05
MAX_NOTA = 2_000
INTENTOS_VENTANA = 5  # lecturas fallidas antes de dar una ventana por ilegible
NO_ANALIZADA = "ventana_no_analizada"
GRACIA_APLICAR = 300  # segundos que se espera a que aparezca una regla cuya creación no se llegó a confirmar
PREFIJO_REF = "centinela_"
TRAMO_HISTORICO = 6 * 3_600  # lo que se pide de una vez al cargar histórico por rangos
CERRADAS = (RECHAZADA, LEGITIMO, CONFIRMADA_FUERA)  # cerradas por una persona: la regla no debe seguir puesta
ACCIONES_PROPUESTA = (
    "aprobar", "aplicar", "rechazar", "legitimo", "confirmada_fuera", "marcar_aplicada", "marcar_retirada",
)  # fmt: skip
# de todo el proceso: el vigía y las peticiones web usan cada uno su Centinela
DECISIONES = Cerrojos()


def prioridad(hay_regla: bool, veredicto: str | None, senales: Mapping[str, bool]) -> int:
    """1 alta, 2 normal, 3 baja. ``veredicto`` es None si ningún modelo ha opinado."""
    if (hay_regla and veredicto != "benigno") or senales.get("puerta_sensible"):
        return 1
    if not hay_regla and veredicto in (None, "duda"):
        return 3
    return 2


def clave_canal(ambito: str, cfg: Mapping[str, Any]) -> str:
    """Identifica un canal entre reinicios, para saber qué ha recibido ya."""
    return f"{ambito}:{cfg.get('tipo')}:{cfg.get('url_env', '')}"


def _envia(canal: Canal, p: Mapping[str, Any], regla: ReglaCompilada | None) -> str:
    """Devuelve el error, o «» si ha ido bien."""
    try:
        canal.envia(p, regla)
    except CentinelaError as e:
        return en_claro(e)
    except Exception as e:  # el mensaje de otra excepción puede llevar la URL con su token
        return f"fallo inesperado ({type(e).__name__})"
    return ""


class Centinela:
    def __init__(
        self,
        cfg: Config,
        entorno: Mapping[str, str] | None = None,
        *,
        almacen: Almacen | None = None,
        consola: bool = True,
    ):
        self.consola = consola  # el servidor no escribe alertas en su salida: acabarían en un registro
        self.bd = almacen or Almacen(cfg.base_datos)
        self.entorno: Mapping[str, str] = os.environ if entorno is None else entorno
        self.errores: dict[str, str] = {}  # último fallo de cada servicio, para enseñarlo
        self.parar: Callable[[], bool] = lambda: False  # se mira entre ventana y ventana
        self._espera: dict[str, tuple[int, float]] = {}  # servicio -> (fallos seguidos, no antes de)
        # servicios a la vez. El vigía y la línea de órdenes ponen el de la configuración
        self.trabajadores = 1
        self._hilos: ThreadPoolExecutor | None = None
        self._libres: queue.SimpleQueue[tuple[int, Centinela]] = queue.SimpleQueue()
        self._cerrado = threading.Event()
        self._generacion = 0  # cambia al recargar: lo anterior se cierra cuando queda libre
        self._en_curso: dict[str, Future[None]] = {}  # servicio -> su última pasada en paralelo
        self.recarga(cfg)

    def recarga(self, cfg: Config, entorno: Mapping[str, str] | None = None) -> None:
        """Cambia el inventario o los secretos sin reabrir la base de datos. Si falla, se queda como estaba."""
        entorno = self.entorno if entorno is None else entorno
        llm = LLM(cfg.llm, entorno) if cfg.llm else None
        canales: list[Canal] = crea_canales(cfg.avisos, entorno)
        anterior = getattr(self, "cfg", None)
        if anterior is not None:
            if (cfg.avisos, cfg.avisos_clientes, entorno) != (anterior.avisos, anterior.avisos_clientes, self.entorno):
                self.bd.olvida_esperas()
            # lo que se ha corregido se vuelve a probar sin esperar
            for nombre in list(self._espera):
                if entorno != self.entorno or cfg.servicios.get(nombre) != anterior.servicios.get(nombre):
                    del self._espera[nombre]
        self.cfg, self.entorno, self.llm, self.canales = cfg, entorno, llm, canales
        configura_proxy(cfg.usar_proxy)
        # las direcciones del inventario las pone un usuario de la web; las del fichero, quien administra el equipo
        self.red = cfg.red if cfg.soc else None
        self._aplicadores: dict[tuple[str, str], Aplicador] = {}
        self._generacion += 1
        self._cierra_libres()
        self._fuentes: dict[str, Fuente] = {}
        self._norm = {n: Normalizador(s.rutas, s.tokens_ua) for n, s in cfg.servicios.items()}

    def fuente(self, s: Servicio) -> Fuente:
        if s.nombre not in self._fuentes:
            self._fuentes[s.nombre] = crea_fuente(s.fuente, self.entorno, self.red)
        return self._fuentes[s.nombre]

    # --- lectura -------------------------------------------------------------------

    def actores_de(self, s: Servicio, momento: int) -> list[dict[str, Any]]:
        """Los de la configuración y los dados de alta desde la web que no han caducado en ``momento``."""
        fijos = [a for a in s.actores if a["caduca"] is None or a["caduca"] > momento]
        return [*fijos, *self.bd.actores(s.nombre, momento)]

    def lee_ventana(self, s: Servicio, inicio: int, segundos: int | None = None) -> ConstructorVentana:
        """Lee la ventana entera o falla. Decidir con datos a medias es peor que no decidir."""
        c = ConstructorVentana(self._norm[s.nombre], actores=self.actores_de(s, inicio))
        limite = time.monotonic() + self.cfg.plazo_servicio_segundos
        try:
            for i, registro in enumerate(self.fuente(s).lee(inicio, inicio + (segundos or s.ventana_minutos * 60)), 1):
                if i > s.max_eventos:
                    raise VentanaError(
                        f"más de {s.max_eventos} registros en la ventana: agrúpalos en la consulta o sube max_eventos",
                        claro=f"Hay más de {s.max_eventos} registros en una ventana: agrúpalos en la consulta del SIEM.",
                    )
                if i % 1_000 == 0 and time.monotonic() > limite:
                    raise FuenteError(
                        f"leer la ventana pasa de {self.cfg.plazo_servicio_segundos} s",
                        claro="El SIEM tarda demasiado en entregar una ventana.",
                    )
                c.agrega(renombra(registro, s.campos))
        except ServicioExternoError as e:
            raise FuenteError(str(e), claro=e.claro) from e
        total = c.validos + c.invalidos
        if not total:
            log.warning("%s: ventana %d sin registros, comprueba que el SIEM los recibe", s.nombre, inicio)
        if total and c.invalidos / total > MAX_INVALIDOS:
            raise self._ilegible(s, c)
        if c.validos and c.sin_ja4 / c.validos > 0.5:
            log.warning("%s: %.0f %% del tráfico sin JA4", s.nombre, 100 * c.sin_ja4 / c.validos)
        return c

    @staticmethod
    def campos_ausentes(s: Servicio, c: ConstructorVentana) -> list[dict[str, Any]]:
        """Qué campos faltan en los registros leídos y qué nombre se ha buscado para cada uno."""
        fuera = []
        for campo in CAMPOS_EVENTO:
            if c.leidos and c.ausentes[campo]:
                fuera.append({
                    "campo": campo, "nombre": s.campos.get(campo, ""), "obligatorio": campo in OBLIGATORIOS,
                    "porcentaje": round(100 * c.ausentes[campo] / c.leidos, 1),
                })  # fmt: skip
        return fuera

    def _ilegible(self, s: Servicio, c: ConstructorVentana) -> VentanaError:
        total = c.validos + c.invalidos
        faltan = [
            f"{x['campo']} (se busca en «{x['nombre']}», falta en el {x['porcentaje']:.0f} %)"
            for x in self.campos_ausentes(s, c)
            if x["obligatorio"]
        ]
        detalle = f". Faltan: {'; '.join(faltan)}" if faltan else ""
        texto = f"{c.invalidos} de {total} registros sin método, ruta o estado: revisa los campos{detalle}"
        return VentanaError(texto, claro=texto)

    def pendientes(self, s: Servicio, ahora: int, dias: int | None = None) -> list[int]:
        """Ventanas cerradas sin procesar, de la más antigua a la más reciente."""
        paso, fin = s.ventana_minutos * 60, s.corte(ahora)
        if dias is not None:
            desde = fin - dias * DIA
        else:
            ultima = self.bd.ultima_ventana(s.nombre)
            # tras una parada larga aquí se analiza como mucho un día: lo anterior lo rellena «rellena»
            desde = max(ultima + paso, fin - DIA) if ultima is not None else fin - paso
        hechas = self.bd.procesadas(s.nombre, desde, fin)
        return [t for t in range(desde, fin, paso) if t not in hechas]

    def hueco(self, s: Servicio, ahora: int) -> list[int]:
        """Ventanas que tras una parada de más de un día se quedarían sin histórico y sin analizar."""
        paso, ultima = s.ventana_minutos * 60, self.bd.ultima_ventana(s.nombre)
        fin = s.corte(ahora)
        if ultima is None or ultima + paso >= fin - DIA:
            return []
        return list(range(max(ultima + paso, fin - s.dias_base * DIA), fin - DIA, paso))

    def rellena(self, s: Servicio, ahora: int) -> int:
        """Carga el hueco como histórico, sin alertas. Hay que hacerlo antes del primer ciclo."""
        ventanas = self.hueco(s, ahora)
        if ventanas:
            desde, hasta = (
                datetime.fromtimestamp(t, UTC) for t in (ventanas[0], ventanas[-1] + s.ventana_minutos * 60)
            )
            log.warning(
                "%s: parada larga, de %s a %s se carga como histórico y no se analiza",
                s.nombre, desde.isoformat(), hasta.isoformat(),
            )  # fmt: skip
            return self._carga_ventanas(s, ventanas)
        return 0

    # --- decisión ------------------------------------------------------------------

    def carga_historico(self, s: Servicio, dias: int, ahora: int | None = None) -> int:
        """Rellena la línea base sin generar alertas. Devuelve cuántas ventanas ha cargado."""
        ventanas = self.pendientes(s, ahora or int(time.time()), dias)
        return self._carga_ventanas(s, ventanas)

    def _carga_ventanas(self, s: Servicio, ventanas: list[int]) -> int:
        norma = self._norm[s.nombre].huella
        self.bd.sella_norma(s.nombre, norma)
        por_rangos = getattr(self.fuente(s), "por_rangos", False)
        paso, hechas = s.ventana_minutos * 60, 0
        while hechas < len(ventanas):
            if por_rangos and self.parar():
                break
            tramo = [t for t in ventanas[hechas : hechas + max(1, TRAMO_HISTORICO // paso)]]
            tramo = [t for t in tramo if t < tramo[0] + TRAMO_HISTORICO]
            sueltas = tramo
            if por_rangos:
                try:
                    sueltas = self._carga_tramo(s, tramo)
                except (ServicioExternoError, CentinelaError) as e:
                    log.warning("%s: no se puede leer por rangos, se sigue ventana a ventana: %s", s.nombre, e)
                    por_rangos = False
            for i, inicio in enumerate(sueltas):
                if self.parar():
                    return hechas + len(tramo) - len(sueltas) + i
                self._carga_una(s, inicio, norma)
            hechas += len(tramo)
            log.info("%s: %d de %d ventanas cargadas", s.nombre, hechas, len(ventanas))
        return hechas

    def _carga_una(self, s: Servicio, inicio: int, norma: str) -> None:
        try:
            c = self.lee_ventana(s, inicio)
        except VentanaError as e:
            if not self._da_por_ilegible(s, inicio, e, avisa=False):
                raise
            return
        with self.bd.transaccion():
            t = c.trafico().agrega()
            self.bd.guarda_ventana(s.nombre, inicio, t, "historico", norma, e5xx=c.e5xx, mitigadas=c.mitigadas)

    def _carga_tramo(self, s: Servicio, tramo: list[int]) -> list[int]:
        """Lee varias ventanas en una sola consulta. Devuelve las que hay que leer una a una."""
        paso, norma = s.ventana_minutos * 60, self._norm[s.nombre].huella
        por_ventana = {t: ConstructorVentana(self._norm[s.nombre], agregado=True) for t in tramo}
        limite = time.monotonic() + self.cfg.plazo_servicio_segundos
        fuente = self.fuente(s)
        for i, (t, registro) in enumerate(fuente.lee_rango(tramo[0], tramo[-1] + paso, paso), 1):  # type: ignore[attr-defined]
            c = por_ventana.get(t // paso * paso)
            if c is None:
                continue
            if c.leidos >= s.max_eventos:
                raise FuenteError(f"más de {s.max_eventos} registros en una ventana")
            if i % 1_000 == 0 and time.monotonic() > limite:
                raise FuenteError("leer el tramo tarda demasiado")
            c.agrega(renombra(registro, s.campos))
        sueltas = []
        with self.bd.transaccion():
            for inicio, c in por_ventana.items():
                total = c.validos + c.invalidos
                if total and c.invalidos / total > MAX_INVALIDOS:
                    sueltas.append(inicio)
                    continue
                trafico = c.trafico()
                self.bd.guarda_ventana(
                    s.nombre, inicio, trafico, "historico", norma, e5xx=c.e5xx, mitigadas=c.mitigadas
                )
        return sueltas

    def historico_desfasado(self, s: Servicio, ahora: int | None = None) -> int:
        """Ventanas del histórico agrupadas con otras rutas o nombres de navegador que los de ahora."""
        t = ahora or int(time.time())
        return len(self.bd.desfasadas(s.nombre, t - s.dias_base * DIA, t, self._norm[s.nombre].huella))

    def recarga_historico(self, s: Servicio, maximo: int = 144, ahora: int | None = None) -> tuple[int, int]:
        """Vuelve a leer las ventanas desfasadas, las más recientes primero. Devuelve hechas y las que quedan.

        Lo que el SIEM ya no conserva se queda como está: nunca se cambia una ventana con datos por una vacía.
        """
        t = ahora or int(time.time())
        norma = self._norm[s.nombre].huella
        viejas = self.bd.desfasadas(s.nombre, t - s.dias_base * DIA, t, norma)
        hechas = 0
        for inicio in viejas[:maximo]:
            c = self.lee_ventana(s, inicio)
            trafico = c.trafico().agrega()
            if not trafico.total and self.bd.total_ventana(s.nombre, inicio):
                continue
            self.bd.sustituye_ventana(s.nombre, inicio, trafico, norma, e5xx=c.e5xx, mitigadas=c.mitigadas)
            hechas += 1
        return hechas, len(viejas) - hechas

    def origen_caido(self, s: Servicio, ahora: int) -> str:
        """Si en la última hora la web responde con muchos más 5xx que de costumbre, dicho en una línea.

        No es una señal de ataque ni genera alertas: sirve para que quien mira sepa que el origen está mal.
        """
        total, fallos, _ = self.bd.origen(s.nombre, ahora - 3_600, ahora)
        antes, fallos_antes, _ = self.bd.origen(s.nombre, ahora - s.dias_base * DIA, ahora - 3_600)
        cuota, base = fallos / total if total else 0.0, fallos_antes / antes if antes else 0.0
        if total < 100 or cuota <= max(0.10, 4 * base):
            return ""
        return f"El origen está fallando: {100 * cuota:.0f} % de respuestas 5xx en la última hora."

    def base_suficiente(self, s: Servicio, inicio: int) -> bool:
        hechas = self.bd.analizadas(s.nombre, inicio - s.dias_base * DIA, inicio)
        return hechas * s.ventana_minutos * 60 >= s.min_dias_base * DIA

    def _ignorados(self, s: Servicio, inicio: int) -> list[str]:
        """Campos cuyo histórico se agrupó de otra manera: compararlos daría saltos falsos."""
        rutas, tokens = self._norm[s.nombre].huella.split("|")
        normas = [n.split("|") for n in self.bd.normas(s.nombre, inicio - s.dias_base * DIA, inicio)]
        fuera = [c for c, i, mia in (("ruta", 0, rutas), ("ua", 1, tokens)) if any(n[i] != mia for n in normas)]
        if fuera:
            log.warning("%s: no se usa %s, recarga el histórico", s.nombre, " ni ".join(fuera))
        return fuera

    def procesa(self, s: Servicio, inicio: int) -> tuple[str, str | None]:
        """Decide sobre una ventana y lo guarda todo en la misma transacción."""
        lectura = self.lee_ventana(s, inicio)
        completa = lectura.trafico()
        resto, repetidas = self._aparta_conocido(s, completa, inicio)
        ignorados: list[str] = []
        if not self.base_suficiente(s, inicio):
            res = Resultado(motor.BASE_INSUFICIENTE, motivo="faltan días de histórico")
        else:
            ignorados = self._ignorados(s, inicio)
            res = analiza(
                resto, self.bd.linea_base(s.nombre, inicio, s.dias_base, s.ajustes.min_dias_semana),
                admitidas=s.admitidas, sensibles=s.sensibles, excepciones=s.excepciones, ajustes=s.ajustes,
                protegida=completa, ignorados=ignorados,
            )  # fmt: skip
        fin = inicio + s.ventana_minutos * 60
        if res.decision == motor.CON_REGLA and self.bd.en_despliegue(s.nombre, inicio, fin):
            res.decision, res.regla, res.motivo, res.otras = motor.SIN_REGLA, None, "hay un despliegue en curso", []
        pico = self._volumen(s, inicio, resto)
        if (
            res.decision == motor.SIN_REGLA
            and res.foco
            and completa.conocido is not None
            and bool((completa.mascara(res.foco) & (completa.conocido == 1)).any())
        ):
            res.motivo += "; la regla tocaría a un actor conocido"
        firma = json.dumps(sorted((x.campo, str(x.valor)) for x in res.saltos))
        if pico and res.decision not in (motor.CON_REGLA, motor.SIN_REGLA):
            res.decision, res.motivo = motor.ALERTA_VOLUMEN, self._motivo_volumen(pico)
            firma = f"volumen:{pico['ruta']}"
        alerta = res.decision in (motor.CON_REGLA, motor.SIN_REGLA, motor.ALERTA_VOLUMEN)
        desde = inicio - self.cfg.silencio_horas * 3600
        repetida = self.bd.repetida(s.nombre, firma, desde, inicio) if alerta else None
        opinion = None
        if alerta and res.decision != motor.ALERTA_VOLUMEN and not repetida and self.llm and s.usar_llm:
            try:
                opinion = self.llm.opina(res)
            except ServicioExternoError as e:
                log.warning("%s: aviso sin explicación del LLM: %s", s.nombre, e)
        datos = self._datos(res)
        campana = ""
        if pico:
            datos["volumen"] = pico
        if lectura.mitigadas:
            datos["medidas"] = {**datos["medidas"], "mitigadas": lectura.mitigadas}
        if lectura.conocidos:
            actores = self.actores_de(s, inicio)
            datos["actores"] = [{"nota": actores[i]["nota"], "peticiones": n} for i, n in lectura.conocidos.items()]
        if alerta and not repetida:
            datos["contexto"], campana = self._contexto(s, inicio, resto, res)
        if ignorados:
            datos["ignorados"] = ignorados
        if opinion:
            datos |= {"veredicto": opinion.veredicto, "explicacion": opinion.explicacion, "debate": opinion.debate}
            if opinion.veredicto == "benigno" and res.regla:
                datos |= {"regla_vetada": res.regla.dic(), "motivo": "el modelo cree que el tráfico es legítimo"}
                res.decision, res.regla, res.otras = motor.SIN_REGLA, None, []
        pid = None
        with self.bd.transaccion():
            self.bd.guarda_ventana(
                s.nombre, inicio, completa.agrega(), res.decision, self._norm[s.nombre].huella,
                e5xx=lectura.e5xx, mitigadas=lectura.mitigadas, volumen=pico is not None,
            )  # fmt: skip
            for r in dict.fromkeys([*repetidas, *([repetida] if repetida else [])]):
                self.bd.vista_otra_vez(r, inicio)
                if self.cfg.recordatorio_horas:
                    self.bd.recuerda(r, inicio, self.cfg.recordatorio_horas * 3600)
            if alerta and not repetida:
                urgencia = prioridad(res.regla is not None, opinion.veredicto if opinion else None, res.senales)
                if res.decision == motor.ALERTA_VOLUMEN:
                    urgencia = 1 if pico and pico["ruta"] else 2

                def crea(regla: Regla | None, datos: dict[str, Any]) -> str:
                    return self.bd.crea_propuesta(
                        s.nombre,
                        inicio,
                        res.decision,
                        firma,
                        regla,
                        datos,
                        cliente=s.cliente,
                        prioridad=urgencia,
                        campana=campana,
                    )

                if res.otras:
                    datos["conjunto"] = {"reglas": len(res.otras) + 1, "cobertura": res.cobertura_conjunta}
                pid = crea(res.regla, datos)
                for o in res.otras:
                    crea(o.regla, datos | {
                        "cobertura": o.cobertura, "casan": o.casan, "colateral": o.colateral,
                        "colateral_sup": o.colateral_sup,
                    })  # fmt: skip
        return res.decision, pid

    def _volumen(self, s: Servicio, inicio: int, ventana: Trafico) -> dict[str, Any] | None:
        """¿Hay mucho más tráfico que a esta hora otros días? En una ruta sensible, en los fallos de una ruta
        sensible o en total, por este orden. Lo conocido y lo exceptuado no cuenta."""
        fuera = np.zeros(len(ventana.n), dtype=bool)
        for r in s.excepciones:
            fuera |= ventana.mascara(r)
        if ventana.conocido is not None:
            fuera |= ventana.conocido == 1
        normal = ventana.filtra(~fuera)
        totales, peticiones, fallos = self.bd.volumen_anterior(s.nombre, inicio, s.dias_base, s.sensibles)
        series: list[tuple[str, str, int, list[int]]] = []
        for ruta in s.sensibles:
            m = normal.condicion("ruta", ruta)
            series.append((ruta, "peticiones", int(normal.n[m].sum()), peticiones[ruta]))
            series.append((ruta, "errores", int(normal.e4xx[m].sum()), fallos[ruta]))
        series.append(("", "peticiones", normal.total, totales))
        for ruta, tipo, ahora, anteriores in series:
            if factor := motor.volumen(ahora, anteriores, s.ajustes):
                mediana = int(np.median(np.asarray(anteriores)))
                return {"ruta": ruta, "tipo": tipo, "ahora": ahora, "mediana": mediana, "factor": factor}
        return None

    @staticmethod
    def _motivo_volumen(pico: Mapping[str, Any]) -> str:
        que = f"las peticiones a {pico['ruta']}" if pico["ruta"] else "las peticiones"
        if pico["tipo"] == "errores":
            que = f"los fallos en {pico['ruta']}"
        veces = f"{pico['factor']:g}".replace(".", ",")
        return f"{que} se han multiplicado por {veces} frente a la misma hora de otros días"

    def _contexto(self, s: Servicio, inicio: int, ventana: Trafico, res: Resultado) -> tuple[dict[str, Any], str]:
        """Lo que necesita quien va a decidir, y la clave para reconocer lo mismo en otro servicio."""
        foco = res.regla or res.foco
        if ventana.conocido is not None:
            ventana = ventana.filtra(ventana.conocido == 0)
        grupo = ventana.filtra(ventana.mascara(foco)) if foco else ventana
        if not grupo.total:
            return {}, ""
        tokens: Counter[str] = Counter()
        for ua, k in grupo.reparto("ua").items():
            tokens.update({t: k for t in set(str(ua).strip("|").split("|")) if t})
        asns = Counter({a: k for a, k in grupo.reparto("asn").items() if a})
        ips: set[str] = set() if grupo.ip is None else {x for x in grupo.ip.tolist() if x}
        rutas: Counter[str] = Counter()
        estados: Counter[int] = Counter()
        if grupo.ruta_completa is not None and grupo.estado is not None:
            for ruta, estado, k in zip(grupo.ruta_completa, grupo.estado.tolist(), grupo.n.tolist(), strict=True):
                rutas[enmascara(ruta)] += k
                estados[estado] += k
        condiciones = foco.dic() if foco else {}
        contexto = {
            "asns": [
                {"asn": a, "peticiones": k, "nombre": red_de(a)[0], "rastreador": red_de(a)[1]}
                for a, k in asns.most_common(5)
            ],
            "uas": [{"ua": u, "peticiones": k} for u, k in tokens.most_common(5)],
            "rutas_muestra": [r for r, _ in rutas.most_common(10)],
            "estados": [{"estado": e, "peticiones": k} for e, k in estados.most_common(5)],
            "ips": len(ips),
            "primera_vez": self.bd.primera_vez(s.nombre, condiciones) if condiciones else None,
        }

        def dominante(campo: str) -> str | int:
            if campo in condiciones:
                return condiciones[campo]
            reparto = grupo.reparto(campo)
            valor = max(reparto, key=lambda v: reparto[v], default="")
            return valor if valor and 2 * reparto[valor] >= grupo.total else ""

        ja4, asn = dominante("ja4"), dominante("asn")
        return contexto, f"{ja4}|{asn}" if ja4 and asn else ""

    def _da_por_ilegible(self, s: Servicio, inicio: int, e: VentanaError, *, avisa: bool) -> bool:
        """Una ventana que no hay manera de leer no puede detener para siempre las siguientes."""
        if self.bd.falla_ventana(s.nombre, inicio) < INTENTOS_VENTANA:
            return False
        volumen = "registros en la ventana" in str(e)
        motivo = "ventana no analizada por volumen: posible ataque volumétrico" if volumen else (
            "ventana no analizada: demasiados registros ilegibles"
        )  # fmt: skip
        log.error("%s: ventana %d, %s (%s)", s.nombre, inicio, motivo, e)
        vacia = ConstructorVentana(self._norm[s.nombre]).trafico()
        desde = inicio - self.cfg.silencio_horas * 3600
        with self.bd.transaccion():
            self.bd.guarda_ventana(s.nombre, inicio, vacia, ILEGIBLE, self._norm[s.nombre].huella)
            if avisa:
                if repetida := self.bd.repetida(s.nombre, NO_ANALIZADA, desde, inicio):
                    self.bd.vista_otra_vez(repetida, inicio)
                else:
                    datos = {"saltos": [], "senales": {}, "medidas": {}, "motivo": motivo}
                    self.bd.crea_propuesta(
                        s.nombre, inicio, NO_ANALIZADA, NO_ANALIZADA, None, datos, cliente=s.cliente, prioridad=1
                    )
        return True

    def _aparta_conocido(self, s: Servicio, t: Trafico, inicio: int) -> tuple[Trafico, list[str]]:
        """Quita lo que ya cubre una propuesta abierta, para no avisar dos veces y ver lo que haya debajo."""
        vistas = []
        for p in self.bd.activas(s.nombre, inicio):
            m = t.mascara(p["regla"])
            if m.any():
                vistas.append(p["id"])
                t = t.filtra(~m)
        return t, vistas

    @staticmethod
    def _datos(res: Resultado) -> dict[str, Any]:
        return {
            "saltos": [asdict(x) for x in res.saltos], "senales": res.senales, "medidas": res.medidas,
            "cobertura": res.cobertura, "casan": res.casan, "colateral": res.colateral,
            "colateral_sup": res.colateral_sup, "motivo": res.motivo,
        }  # fmt: skip

    # --- aplicar en el WAF ---------------------------------------------------------

    def aplicador(self, waf: str, secreto_env: str = "") -> Aplicador:
        """Con el token de ``secreto_env`` si está puesto, y si no con el global."""
        proveedor, general = APLICADORES[waf], self._general(waf)
        url = str(general.get("url", proveedor.url))
        token = self.entorno.get(secreto_env, "") if secreto_env else ""
        clave = (waf, secreto_env if token else "")
        if clave not in self._aplicadores:
            token = token or self.entorno.get(str(general.get("secreto_env", "")), "")
            if not token:
                claro = f"Falta el token de {proveedor.nombre}: revisa la conexión o la configuración del servidor."
                raise ConfigError(f"falta el token de {proveedor.nombre}: revisa [{waf}] secreto_env", claro=claro)
            self._aplicadores[clave] = proveedor.crea(token, url)
        return self._aplicadores[clave]

    def _general(self, waf: str) -> Mapping[str, Any]:
        """La sección de la configuración que manda sobre ese WAF: hoy solo existe [cloudflare]."""
        return self.cfg.cloudflare if waf == "cloudflare" else {}

    def por_que_no_aplica(self, servicio: str) -> str:
        """Vacío si Centinela puede crear reglas en el WAF de ese servicio; si no, el motivo."""
        s = self.cfg.servicios.get(servicio)
        if s is None:
            return "El servicio ya no está dado de alta."
        if s.waf not in APLICADORES or not s.zona:
            nombres = " o ".join(a.nombre for a in APLICADORES.values())
            return f"Crear la regla desde Centinela solo funciona con {nombres} y con el dominio elegido."
        if not self._general(s.waf).get("permitir_aplicar"):
            return "El servidor no tiene activado crear reglas en el WAF (permitir_aplicar)."
        if not s.permite_aplicar:
            return "En este servicio Centinela no crea reglas (permite_aplicar): cópiala en el WAF."
        accion = accion_de(s.waf, s.opciones_waf)
        if accion in BLOQUEOS and not s.permite_bloqueo:
            return f"La acción «{accion}» bloquea y este servicio no lo permite (permite_bloqueo)."
        if accion in VISIBLES and not s.permite_afectar_visitantes:
            return (
                f"La acción «{accion}» la notan los visitantes y este servicio no lo permite "
                "(permite_afectar_visitantes): cópiala en el WAF."
            )
        return ""

    def puede_aplicar(self, servicio: str) -> bool:
        return not self.por_que_no_aplica(servicio)

    def doble_aprobacion(self, servicio: str) -> bool:
        """Si quien aprueba la regla no puede ser quien la cree en el WAF."""
        s = self.cfg.servicios.get(servicio)
        if s is None or s.waf not in APLICADORES:
            return False
        if s.doble_aprobacion is not None:
            return s.doble_aprobacion
        return accion_de(s.waf, s.opciones_waf) in VISIBLES

    def quien(self, pid: str, accion: str) -> str:
        """La última persona que hizo eso con la propuesta."""
        return next((x["persona"] for x in reversed(self.bd.auditoria(pid)) if x["accion"] == accion), "")

    def aprueba(self, pid: str, persona: str, motivo: str, horas: int | None = None, *, aplicar: bool = False) -> int:
        """Aprueba una regla y, si se pide, la crea en Cloudflare. Devuelve cuándo caduca."""
        persona = persona.strip()
        with DECISIONES.de(pid):
            p = self.bd.propuesta(pid)
            caduca = int(time.time()) + (horas or self.cfg.caducidad_horas) * 3600
            if aplicar:
                if porque := self.por_que_no_aplica(p["servicio"]):
                    raise CentinelaError(f"no se puede crear la regla: {porque}", claro=porque)
                if p["estado"] == PENDIENTE and self.doble_aprobacion(p["servicio"]):
                    claro = "Este servicio pide doble aprobación: apruébala y que otra persona cree la regla."
                    raise CentinelaError(claro)
            # primero queda escrito quién lo ha decidido, y después se toca el WAF
            sin_crear = not p["aplicada"] or p["aplicada"].get("pendiente")
            if aplicar and p["estado"] == APROBADA and sin_crear:
                if p["caduca"] <= time.time():
                    raise CentinelaError(f"la propuesta {pid} ya ha vencido")
                if self.doble_aprobacion(p["servicio"]) and persona == self.quien(pid, APROBADA):
                    claro = "Este servicio pide doble aprobación: la regla la tiene que crear otra persona."
                    raise CentinelaError(claro)
                caduca = p["caduca"]  # ya estaba aprobada: solo falta crearla
            else:
                self.bd.revisa(pid, APROBADA, persona, motivo, caduca)
            if aplicar:
                self._crea(self.bd.propuesta(pid), persona)
        return caduca

    def _crea(self, p: Mapping[str, Any], persona: str) -> None:
        """Apunta la intención antes de llamar: si la respuesta se pierde, se sabe que puede estar puesta."""
        pid, s, regla = p["id"], self.cfg.servicios[p["servicio"]], self.compila(p)
        assert regla is not None  # noqa: S101 - «revisa» no deja aprobar una alerta sin regla
        if p["aplicada"] and p["aplicada"].get("manual"):
            raise CentinelaError(f"la regla {pid} ya está marcada como aplicada a mano")
        cf = self.aplicador(s.waf, s.secreto_waf_env)
        secreto = {"secreto": s.secreto_waf_env} if s.secreto_waf_env else {}
        intento = {
            "pendiente": True, "waf": s.waf, "zona": s.zona, "desde": int(time.time()), "persona": persona, **secreto,
        }  # fmt: skip
        with self.bd.transaccion():
            self.bd.apunta_aplicada(pid, intento)
            self.bd.anota(pid, persona, "aplicando", "se va a crear la regla en el WAF")
        aprobo = self.quien(pid, APROBADA)
        descripcion = f"Centinela {pid} [inst:{self.bd.instancia()}], aprobada por {aprobo}, aplicada por {persona}"
        try:
            donde = cf.aplica(s.zona, PREFIJO_REF + pid, regla.cuerpo, regla.accion, descripcion[:200])
        except ServicioExternoError as e:
            if 400 <= e.codigo < 500 and e.codigo != 408:  # rechazada: seguro que no se ha creado
                with self.bd.transaccion():
                    self.bd.apunta_aplicada(pid, None)
                    self.bd.anota(pid, persona, "no aplicada", en_claro(e))
            else:
                log.error("regla %s: no se sabe si se ha creado, se comprobará: %s", pid, e)
            raise
        # «secreto» hace falta para retirarla aunque luego se dé de baja al cliente
        self.bd.marca_aplicada(pid, {**donde, "waf": s.waf, **secreto}, persona)

    def _token_de(self, p: Mapping[str, Any]) -> str:
        secreto = str((p["aplicada"] or {}).get("secreto", ""))
        actual = self.cfg.servicios.get(p["servicio"])
        if not self.entorno.get(secreto) and actual:
            secreto = actual.secreto_waf_env
        return secreto

    def retira_vencidas(self) -> int:
        """Quita del WAF las reglas caducadas o cerradas. Lo que falle se reintenta en cada ciclo."""
        return sum(not self.retira(p["id"]) for p in self.bd.por_retirar())

    def retira(self, pid: str) -> bool:
        """Falso si la regla debería quitarse y sigue puesta."""
        with DECISIONES.de(pid):
            p = self.bd.propuesta(pid)
            donde = p["aplicada"]
            # lo puesto a mano solo lo puede quitar quien lo puso
            if not donde or donde.get("manual") or p["estado"] not in (CADUCADA, *CERRADAS):
                return True
            persona = (self.quien(pid, p["estado"]) if p["estado"] in CERRADAS else "") or "centinela"
            try:
                cf = self.aplicador(donde.get("waf", "cloudflare"), self._token_de(p))
                if donde.get("pendiente"):
                    ref = PREFIJO_REF + pid
                    puesta = next((r for r in cf.reglas(donde["zona"]) if r["ref"] == ref), None)
                    if puesta is None:
                        if time.time() - donde.get("desde", 0) >= GRACIA_APLICAR:
                            with self.bd.transaccion():
                                self.bd.apunta_aplicada(pid, None)
                                self.bd.anota(pid, "centinela", "no aplicada", "la regla no llegó a crearse")
                        return True
                    cf.retira(puesta)
                else:
                    cf.retira(donde)
            except CentinelaError as e:
                self.bd.apunta_aplicada(pid, {**donde, "error": en_claro(e)[:300]})
                log.error("la regla %s sigue en el WAF: %s", pid, e)
                return False
            self.bd.marca_aplicada(pid, None, persona, "retirada del WAF")
            log.info("%s: regla %s retirada del WAF", p["servicio"], pid)
            return True

    def reconcilia(self) -> int:
        """Compara lo que hay en el WAF con lo que dice la base. Devuelve en cuántas zonas no se ha podido."""
        zonas: dict[tuple[str, str], str] = {}
        for s in self.cfg.servicios.values():
            if s.waf in APLICADORES and s.zona and s.permite_aplicar and self._general(s.waf).get("permitir_aplicar"):
                zonas.setdefault((s.waf, s.zona), s.secreto_waf_env)
        for p in self.bd.con_aplicada():
            if zona := p["aplicada"].get("zona"):
                zonas.setdefault((p["aplicada"].get("waf", "cloudflare"), zona), self._token_de(p))
        fallos = 0
        for (waf, zona), secreto in zonas.items():
            try:
                self._reconcilia_zona(waf, zona, secreto)
            except CentinelaError as e:
                fallos += 1
                log.error("no se han podido revisar las reglas de la zona %s: %s", zona, e)
        return fallos

    def _reconcilia_zona(self, waf: str, zona: str, secreto: str) -> None:
        cf, vistas = self.aplicador(waf, secreto), set()
        for r in cf.reglas(zona):
            if not r["ref"].startswith(PREFIJO_REF):
                continue
            pid = r["ref"].removeprefix(PREFIJO_REF)
            vistas.add(pid)
            with DECISIONES.de(pid):
                self._concilia(cf, pid, {**r, "waf": waf}, secreto)
        for p in self.bd.con_aplicada():
            if p["aplicada"].get("zona") != zona or not p["aplicada"].get("pendiente") or p["id"] in vistas:
                continue
            with DECISIONES.de(p["id"]):
                donde = self.bd.propuesta(p["id"])["aplicada"] or {}
                if donde.get("pendiente") and time.time() - donde.get("desde", 0) >= GRACIA_APLICAR:
                    with self.bd.transaccion():
                        self.bd.apunta_aplicada(p["id"], None)
                        self.bd.anota(p["id"], "centinela", "no aplicada", "la regla no llegó a crearse")

    def _concilia(self, cf: Aplicador, pid: str, r: Mapping[str, str], secreto: str) -> None:
        try:
            p = self.bd.propuesta(pid)
        except NoExisteError:
            # otra instalación puede escribir en la misma zona: solo se borra lo que lleva la marca propia
            if f"[inst:{self.bd.instancia()}]" in r["descripcion"]:
                cf.retira(r)
                log.warning("regla %s sin propuesta en la base: retirada del WAF", pid)
            else:
                log.warning("regla %s en el WAF que no es de esta instalación: no se toca", pid)
            return
        donde = p["aplicada"]
        if p["estado"] == APROBADA:
            if not donde or donde.get("pendiente"):
                puesta = {k: v for k, v in r.items() if k not in ("ref", "descripcion")}
                if secreto:
                    puesta["secreto"] = secreto
                persona = (donde or {}).get("persona") or "centinela"
                self.bd.marca_aplicada(pid, puesta, persona, "confirmada al revisar el WAF")
            return
        cf.retira(r)
        with self.bd.transaccion():
            self.bd.apunta_aplicada(pid, None)
            self.bd.anota(pid, "centinela", "retirada", "no debía estar en el WAF")

    # --- decisiones de usuarios (modo SOC) -----------------------------------------

    def _decidible(self, usuario: Usuario, pid: str) -> dict[str, Any]:
        p = self.bd.propuesta(pid, usuario.clientes_visibles())
        if not usuario.puede("decidir", p["cliente"]):
            raise PermisoError(f"{usuario.nombre} no puede decidir sobre las propuestas de {p['cliente']}")
        return p

    def decide(self, usuario: Usuario, pid: str, accion: str, motivo: str) -> int | None:
        """Una de ``ACCIONES_PROPUESTA``. Devuelve cuándo caduca si se aprueba."""
        self._decidible(usuario, pid)
        return self.resuelve(pid, accion, usuario.nombre, motivo)

    def resuelve(self, pid: str, accion: str, persona: str, motivo: str = "", horas: int | None = None) -> int | None:
        """El único camino de una decisión, venga de la web, del panel o de la línea de órdenes."""
        estados = {"rechazar": RECHAZADA, "legitimo": LEGITIMO, "confirmada_fuera": CONFIRMADA_FUERA}
        if accion in estados:
            with DECISIONES.de(pid):
                self.bd.revisa(pid, estados[accion], persona, motivo)
            self.retira(pid)
            return None
        if accion in ("marcar_aplicada", "marcar_retirada"):
            with DECISIONES.de(pid), self.bd.transaccion():
                self._marca_a_mano(pid, accion == "marcar_aplicada", persona.strip(), motivo.strip())
            return None
        if accion not in ("aprobar", "aplicar"):
            raise CentinelaError("acción desconocida")
        return self.aprueba(pid, persona, motivo, horas, aplicar=accion == "aplicar")

    def _marca_a_mano(self, pid: str, puesta: bool, persona: str, motivo: str) -> None:
        """Para los WAF en los que Centinela no escribe: alguien dice que ha puesto o quitado la regla."""
        if not persona:
            raise CentinelaError("hace falta indicar quién revisa la propuesta")
        p = self.bd.propuesta(pid)
        donde = p["aplicada"]
        if puesta:
            if p["estado"] != APROBADA or donde:
                claro = "Solo se puede marcar como aplicada una regla aprobada que no conste como puesta."
                raise CentinelaError(claro)
            donde = {"manual": True, "desde": int(time.time()), "persona": persona}
            self.bd.marca_aplicada(pid, donde, persona, motivo or "puesta a mano en el WAF")
            return
        if not donde or not donde.get("manual"):
            raise CentinelaError("Solo se puede marcar como retirada una regla que se marcó como aplicada a mano.")
        self.bd.marca_aplicada(pid, None, persona, motivo or "quitada a mano del WAF")
        if p["estado"] == APROBADA:  # ya no está puesta: se da por vencida, sin avisar de que hay que quitarla
            self.bd.vence(pid)

    def asigna(self, usuario: Usuario, pid: str, destinatario: Usuario | None) -> None:
        p = self._decidible(usuario, pid)
        if destinatario and not destinatario.puede("decidir", p["cliente"]):
            raise CentinelaError(f"{destinatario.nombre} no puede decidir sobre las propuestas de {p['cliente']}")
        self.bd.asigna(pid, destinatario.nombre if destinatario else None, usuario.nombre)

    def comenta(self, usuario: Usuario, pid: str, texto: str) -> None:
        self._decidible(usuario, pid)
        if not texto.strip() or len(texto) > MAX_NOTA:
            raise CentinelaError(f"la nota debe tener entre 1 y {MAX_NOTA} caracteres")
        self.bd.anade_nota(pid, usuario.nombre, texto.strip())

    # --- avisos --------------------------------------------------------------------

    def compila(self, p: Mapping[str, Any], waf: str | None = None) -> ReglaCompilada | None:
        if not p["regla"]:
            return None
        s = self.cfg.servicios.get(p["servicio"])
        if s is None and waf is None:
            raise CentinelaError(
                f"el servicio {p['servicio']} ya no está en la configuración, indica --waf",
                claro=f"El servicio {p['servicio']} ya no está dado de alta: no se puede generar su regla.",
            )
        destino = waf or (s.waf if s else "")
        return compila(
            p["regla"], destino, nombre=f"centinela-{p['id']}", horas=self.cfg.caducidad_horas,
            opciones=s.opciones_waf if s and destino == s.waf else None,
            fin=datetime.fromtimestamp(p["caduca"], UTC) if p["caduca"] else None,
        )  # fmt: skip

    def _canales_de(self, cliente: str) -> list[tuple[str, Canal | str]]:
        """Los globales y los propios del cliente, cada uno con su clave; el que no se puede crear, con el porqué."""
        fuera: list[tuple[str, Canal | str]] = []
        for cfg, canal in zip(self.cfg.avisos or [{"tipo": "consola"}], self.canales, strict=True):
            fuera.append((clave_canal("global", cfg), canal))
        if not self.consola:
            fuera = [(clave, canal) for clave, canal in fuera if not isinstance(canal, Consola)]
        for cfg in self.cfg.avisos_clientes.get(cliente, []):
            if cfg.get("tipo") == "consola" and not self.consola:
                continue
            try:
                fuera.append((clave_canal("cliente", cfg), crea_canales([cfg], self.entorno, self.red)[0]))
            except CentinelaError as e:
                fuera.append((clave_canal("cliente", cfg), en_claro(e)))
            except (OSError, ValueError) as e:
                fuera.append((clave_canal("cliente", cfg), f"configuración no válida ({type(e).__name__})"))
        return fuera

    def _entrega(self, p: Mapping[str, Any], caidos: set[tuple[str, str]]) -> bool:
        """Envía a los canales que aún no lo han recibido. Verdadero si ya lo tienen todos."""
        if p["estado"] in CERRADAS:  # ya la ha visto una persona: avisar ahora solo confunde
            return True
        hechos, completo = self.bd.entregados(p["id"]), True
        try:
            # también si se aprobó antes de poder avisar: el mensaje sigue siendo el de una regla
            regla = self.compila(p) if p["estado"] != CADUCADA else None
        except CentinelaError as e:
            log.error("aviso %s sin enviar, se reintentará: %s", p["id"], e)
            return False
        for clave, canal in self._canales_de(p["cliente"]):
            if clave in hechos:
                continue
            roto = isinstance(canal, str)
            if (p["cliente"], clave) in caidos or (
                not roto and self.bd.en_espera(p["cliente"], clave, int(time.time()))
            ):
                completo = False
                continue
            error = canal if isinstance(canal, str) else _envia(canal, p, regla)
            if error:
                completo = False
                caidos.add((p["cliente"], clave))  # un canal caído no se prueba con cada aviso pendiente
                self.bd.anota_fallo_aviso(p["cliente"], clave, error)
                log.error("aviso %s sin enviar por %s, se reintentará: %s", p["id"], clave, error)
            else:
                with self.bd.transaccion():
                    if self._fase(self.bd.propuesta(p["id"])) == self._fase(p):
                        self.bd.marca_entrega(p["id"], clave)
                    self.bd.quita_fallo_aviso(p["cliente"], clave)
        return completo

    @staticmethod
    def _fase(p: Mapping[str, Any]) -> tuple[bool, int]:
        """Cambia cuando hay un aviso nuevo que dar sobre la misma propuesta."""
        return p["estado"] == CADUCADA, p["recordatorios"]

    def avisa(self) -> int:
        """Envía lo pendiente. Lo que falle se reintenta, solo en el canal que falló."""
        fallos, caidos = 0, set[tuple[str, str]]()
        for p in self.bd.sin_avisar():
            if p["servicio"] not in self.cfg.servicios:
                continue
            try:
                completo = self._entrega(p, caidos)
                if completo:
                    with self.bd.transaccion():
                        if self._fase(self.bd.propuesta(p["id"])) == self._fase(p):
                            self.bd.marca_avisada(p["id"])
            except Exception as e:  # un aviso que no se puede preparar no detiene los demás
                donde = "".join(traceback.format_tb(e.__traceback__))
                log.error("aviso %s: fallo inesperado (%s)\n%s", p["id"], type(e).__name__, donde)
                completo = False
            fallos += not completo
        return fallos

    def reenvia_auditoria(self) -> None:
        """Copia al SIEM lo que se haya apuntado desde la última vez, si está configurado."""
        if self.cfg.auditoria:
            Reenvio(self.cfg.auditoria, self.entorno).envia(self.bd)

    # --- ciclo ---------------------------------------------------------------------

    def _fallo(self, nombre: str, e: Exception) -> None:
        if isinstance(e, CentinelaError):
            self.errores[nombre] = en_claro(e)
            log.error("%s: %s", nombre, e)
        else:  # sin el mensaje de la excepción: puede llevar dentro una cabecera con su secreto
            self.errores[nombre] = f"fallo inesperado ({type(e).__name__})"
            donde = "".join(traceback.format_tb(e.__traceback__))
            log.error("%s: fallo inesperado (%s)\n%s", nombre, type(e).__name__, donde)

    def _ha_ido_bien(self, nombre: str) -> None:
        self.errores.pop(nombre, None)
        self._espera.pop(nombre, None)

    def _ha_fallado(self, nombre: str, e: Exception) -> None:
        self._fallo(nombre, e)
        if not isinstance(e, VentanaError):  # ahí la fuente responde y hay que llegar a los intentos
            seguidos = self._espera.get(nombre, (0, 0.0))[0] + 1
            pausa = min(3_600, 60 * 2 ** min(10, seguidos - 2)) if seguidos > 1 else 0
            self._espera[nombre] = seguidos, time.monotonic() + pausa

    # --- varios servicios a la vez ---------------------------------------------------

    def _presta(self) -> tuple[int, Centinela]:
        """Un Centinela con su propia conexión a la base, para un hilo."""
        while True:
            try:
                generacion, c = self._libres.get_nowait()
            except queue.Empty:
                almacen = Almacen(self.cfg.base_datos, compartible=True)
                c = Centinela(self.cfg, self.entorno, almacen=almacen, consola=self.consola)
                c.errores, c._espera, c.parar = self.errores, self._espera, lambda: self.parar()
                return self._generacion, c
            if generacion == self._generacion:
                return generacion, c
            c.bd.cierra()

    def _cierra_libres(self) -> None:
        while True:
            try:
                self._libres.get_nowait()[1].bd.cierra()
            except queue.Empty:
                return

    def _turno(self, s: Servicio, t: int, empezados: dict[str, float]) -> None:
        empezados[s.nombre] = time.monotonic()
        generacion, c = self._presta()
        try:
            c._vigila(s, t)
        finally:
            if generacion == self._generacion and not self._cerrado.is_set():
                self._libres.put((generacion, c))
            else:
                c.bd.cierra()

    def _en_paralelo(self, servicios: Iterable[Servicio], t: int, latido: Callable[[], None]) -> int:
        """Cada servicio en un hilo, sin esperar más de la cuenta por uno que no contesta.

        El que se pasa de su plazo se deja terminar aparte y no se vuelve a lanzar hasta que acabe.
        """
        if self._hilos is None:
            self._hilos = ThreadPoolExecutor(self.trabajadores, "centinela")
            self._cerrado.clear()
        fallos, empezados = 0, dict[str, float]()
        pendientes: dict[Future[None], str] = {}
        for s in servicios:
            previo = self._en_curso.get(s.nombre)
            if previo is not None and not previo.done():
                fallos += 1
                continue
            futuro = self._hilos.submit(self._turno, s, t, empezados)
            self._en_curso[s.nombre] = futuro
            pendientes[futuro] = s.nombre
        plazo = self.cfg.plazo_servicio_segundos
        atascados = 0
        while pendientes:
            latido()
            hechos, _ = wait(pendientes, timeout=min(1.0, plazo), return_when=FIRST_COMPLETED)
            for f in hechos:
                nombre = pendientes.pop(f)
                error = f.exception()
                if error is None:
                    self._ha_ido_bien(nombre)
                elif isinstance(error, Exception):
                    fallos += 1
                    self._ha_fallado(nombre, error)
                else:
                    raise error
            ahora = time.monotonic()
            for f, nombre in list(pendientes.items()):
                # «_vigila» ya para al acabarse su plazo: el margen es para la lectura que esté a medias
                if nombre in empezados and ahora - empezados[nombre] > plazo * 1.5:
                    del pendientes[f]
                    fallos, atascados = fallos + 1, atascados + 1
                    self._ha_fallado(nombre, FuenteError("el servicio no termina en su plazo"))
            if atascados >= self.trabajadores:  # no queda ningún hilo libre: el resto, en la próxima pasada
                for f in [f for f in pendientes if f.cancel()]:
                    del pendientes[f]
                    fallos += 1
        return fallos

    def detiene(self) -> None:
        """Cierra los hilos y sus conexiones. No espera a los que sigan leyendo."""
        self._cerrado.set()
        if self._hilos is not None:
            self._hilos.shutdown(wait=False, cancel_futures=True)
            self._hilos = None
        self._cierra_libres()

    def _vigila(self, s: Servicio, t: int) -> None:
        """Las ventanas pendientes de un servicio, sin pasarse de su tiempo."""
        limite = time.monotonic() + self.cfg.plazo_servicio_segundos
        self.bd.sella_norma(s.nombre, self._norm[s.nombre].huella)
        for inicio in self.pendientes(s, t):
            if self.parar():
                return
            if time.monotonic() > limite:
                log.warning("%s: se ha acabado su tiempo en esta pasada, sigue en la próxima", s.nombre)
                return
            try:
                decision, pid = self.procesa(s, inicio)
            except VentanaError as e:
                if not self._da_por_ilegible(s, inicio, e, avisa=True):
                    raise
                continue
            log.info("%s: ventana %d, %s%s", s.nombre, inicio, decision, f" ({pid})" if pid else "")

    @staticmethod
    def _aislado(que: str, funcion: Callable[[], object]) -> int:
        """Cada tarea del final del ciclo se hace aunque falle otra. Devuelve los fallos."""
        try:
            r = funcion()
        except Exception as e:
            detalle = str(e) if isinstance(e, CentinelaError) else type(e).__name__
            donde = "".join(traceback.format_tb(e.__traceback__))
            log.error("no se ha podido %s: %s\n%s", que, detalle, donde)
            return 1
        return r if isinstance(r, int) else 0

    def ciclo(
        self,
        ahora: int | None = None,
        excluir: Container[str] = (),
        *,
        avisar: bool = True,
        latido: Callable[[], None] = lambda: None,
    ) -> int:
        """Una pasada por todos los servicios. Devuelve cuántas cosas han fallado."""
        t = ahora or int(time.time())
        fallos = 0
        toca = []
        for s in self.cfg.servicios.values():
            if s.nombre in excluir:
                continue
            if time.monotonic() < self._espera.get(s.nombre, (0, 0.0))[1]:  # sigue contando como caído
                fallos += 1
                continue
            toca.append(s)
        if self.trabajadores > 1 and len(toca) > 1:
            fallos += self._en_paralelo(toca, t, latido)
        else:
            for s in toca:
                latido()
                try:
                    self._vigila(s, t)
                    self._ha_ido_bien(s.nombre)
                except Exception as e:  # un fallo con un cliente no puede dejar sin vigilar a los demás
                    fallos += 1
                    self._ha_fallado(s.nombre, e)
        latido()
        fallos += self._aislado(
            "purgar lo antiguo", lambda: self.bd.purga_antiguo(t - self.cfg.retencion_dias * DIA, t)
        )
        fallos += self._aislado("caducar las reglas", lambda: self.bd.caduca_aprobadas(t))
        fallos += self._aislado("retirar las reglas vencidas", self.retira_vencidas)
        fallos += self._aislado("revisar las reglas del WAF", self.reconcilia)
        if avisar:
            fallos += self._aislado("avisar", lambda: int(bool(self.avisa())))
            fallos += self._aislado("reenviar la auditoría", self.reenvia_auditoria)
        for s in self.cfg.servicios.values():
            antes = t - (s.dias_base + 1) * DIA
            fallos += self._aislado("purgar el histórico", partial(self.bd.purga_servicio, s.nombre, antes))
        # lo de un servicio que hoy no está en la configuración se guarda mientras dure la retención
        fallos += self._aislado("purgar el histórico", lambda: self.bd.purga(t - self.cfg.retencion_dias * DIA))
        return fallos
