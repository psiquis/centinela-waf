"""El ciclo completo: leer la ventana, decidir, guardar y avisar."""

from __future__ import annotations

import json
import logging
import os
import time
import traceback
from collections.abc import Callable, Container, Mapping
from dataclasses import asdict
from datetime import UTC, datetime
from functools import partial
from typing import Any

from centinela import motor
from centinela.acceso import Usuario
from centinela.almacen import APROBADA, CADUCADA, DIA, ILEGIBLE, PENDIENTE, RECHAZADA, Almacen
from centinela.avisos import Canal, Consola, crea_canales
from centinela.cerrojos import Cerrojos
from centinela.cloudflare import API, Analiticas, Cloudflare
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
from centinela.modelo import ConstructorVentana, Normalizador, Regla, Trafico
from centinela.motor import Resultado, analiza

log = logging.getLogger("centinela")
MAX_INVALIDOS = 0.05
MAX_NOTA = 2_000
INTENTOS_VENTANA = 5  # lecturas fallidas antes de dar una ventana por ilegible
NO_ANALIZADA = "ventana_no_analizada"
GRACIA_APLICAR = 300  # segundos que se espera a que aparezca una regla cuya creación no se llegó a confirmar
PREFIJO_REF = "centinela_"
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
        self._cf: Cloudflare | None = None
        self._cf_propios: dict[str, Cloudflare] = {}
        self._fuentes: dict[str, Fuente] = {}
        self._norm = {n: Normalizador(s.rutas, s.tokens_ua) for n, s in cfg.servicios.items()}

    def fuente(self, s: Servicio) -> Fuente:
        if s.nombre not in self._fuentes:
            self._fuentes[s.nombre] = crea_fuente(s.fuente, self.entorno, self.red)
        return self._fuentes[s.nombre]

    # --- lectura -------------------------------------------------------------------

    def lee_ventana(self, s: Servicio, inicio: int, segundos: int | None = None) -> ConstructorVentana:
        """Lee la ventana entera o falla. Decidir con datos a medias es peor que no decidir."""
        c = ConstructorVentana(self._norm[s.nombre])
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
            raise VentanaError(f"{c.invalidos} de {total} registros sin método, ruta o estado: revisa los campos")
        if c.validos and c.sin_ja4 / c.validos > 0.5:
            log.warning("%s: %.0f %% del tráfico sin JA4", s.nombre, 100 * c.sin_ja4 / c.validos)
        return c

    def pendientes(self, s: Servicio, ahora: int, dias: int | None = None) -> list[int]:
        """Ventanas cerradas sin procesar, de la más antigua a la más reciente."""
        paso = s.ventana_minutos * 60
        fin = (ahora - s.retraso_minutos * 60) // paso * paso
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
        fin = (ahora - s.retraso_minutos * 60) // paso * paso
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
        fuente = self.fuente(s)
        if isinstance(fuente, Analiticas) and ventanas:
            self._historico_de_golpe(s, fuente, ventanas)
            return len(ventanas)
        for i, inicio in enumerate(ventanas, 1):
            if self.parar():
                return i - 1
            try:
                t = self.lee_ventana(s, inicio).trafico().agrega()
            except VentanaError as e:
                if not self._da_por_ilegible(s, inicio, e, avisa=False):
                    raise
                continue
            with self.bd.transaccion():
                self.bd.guarda_ventana(s.nombre, inicio, t, "historico", norma)
            if i % 50 == 0 or i == len(ventanas):
                log.info("%s: %d de %d ventanas cargadas", s.nombre, i, len(ventanas))
        return len(ventanas)

    def _historico_de_golpe(self, s: Servicio, fuente: Analiticas, ventanas: list[int]) -> None:
        """Las analíticas devuelven rangos largos con el minuto de cada grupo: mil consultas menos."""
        paso, faltan = s.ventana_minutos * 60, set(ventanas)
        norma = self._norm[s.nombre].huella
        por_ventana = {t: ConstructorVentana(self._norm[s.nombre]) for t in ventanas}
        try:
            for t, registro in fuente.lee_historico(ventanas[0], ventanas[-1] + paso):
                inicio = t // paso * paso
                if inicio in faltan:
                    por_ventana[inicio].agrega(renombra(registro, s.campos))
        except ServicioExternoError as e:
            raise FuenteError(str(e), claro=e.claro) from e
        with self.bd.transaccion():
            for inicio, c in por_ventana.items():
                self.bd.guarda_ventana(s.nombre, inicio, c.trafico().agrega(), "historico", norma)
        log.info("%s: %d ventanas cargadas", s.nombre, len(ventanas))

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
            trafico = self.lee_ventana(s, inicio).trafico().agrega()
            if not trafico.total and self.bd.total_ventana(s.nombre, inicio):
                continue
            self.bd.sustituye_ventana(s.nombre, inicio, trafico, norma)
            hechas += 1
        return hechas, len(viejas) - hechas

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
        completa = self.lee_ventana(s, inicio).trafico()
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
        firma = json.dumps(sorted((x.campo, str(x.valor)) for x in res.saltos))
        alerta = res.decision in (motor.CON_REGLA, motor.SIN_REGLA)
        desde = inicio - self.cfg.silencio_horas * 3600
        repetida = self.bd.repetida(s.nombre, firma, desde, inicio) if alerta else None
        opinion = None
        if alerta and not repetida and self.llm and s.usar_llm:
            try:
                opinion = self.llm.opina(res)
            except ServicioExternoError as e:
                log.warning("%s: aviso sin explicación del LLM: %s", s.nombre, e)
        datos = self._datos(res)
        if ignorados:
            datos["ignorados"] = ignorados
        if opinion:
            datos |= {"veredicto": opinion.veredicto, "explicacion": opinion.explicacion, "debate": opinion.debate}
            if opinion.veredicto == "benigno" and res.regla:
                datos |= {"regla_vetada": res.regla.dic(), "motivo": "el modelo cree que el tráfico es legítimo"}
                res.decision, res.regla, res.otras = motor.SIN_REGLA, None, []
        pid = None
        with self.bd.transaccion():
            self.bd.guarda_ventana(s.nombre, inicio, completa.agrega(), res.decision, self._norm[s.nombre].huella)
            for r in dict.fromkeys([*repetidas, *([repetida] if repetida else [])]):
                self.bd.vista_otra_vez(r, inicio)
                if self.cfg.recordatorio_horas:
                    self.bd.recuerda(r, inicio, self.cfg.recordatorio_horas * 3600)
            if alerta and not repetida:
                urgencia = prioridad(res.regla is not None, opinion.veredicto if opinion else None, res.senales)

                def crea(regla: Regla | None, datos: dict[str, Any]) -> str:
                    return self.bd.crea_propuesta(
                        s.nombre, inicio, res.decision, firma, regla, datos, cliente=s.cliente, prioridad=urgencia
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

    def cloudflare(self, secreto_env: str = "") -> Cloudflare:
        """Con el token de ``secreto_env`` si está puesto, y si no con el global."""
        url = str(self.cfg.cloudflare.get("url", API))
        if token := self.entorno.get(secreto_env, "") if secreto_env else "":
            if secreto_env not in self._cf_propios:
                self._cf_propios[secreto_env] = Cloudflare(token, url)
            return self._cf_propios[secreto_env]
        if self._cf is None:
            token = self.entorno.get(str(self.cfg.cloudflare.get("secreto_env", "")), "")
            if not token:
                claro = "Falta el token de Cloudflare: revisa la conexión o la configuración del servidor."
                raise ConfigError("falta el token de Cloudflare: revisa [cloudflare] secreto_env", claro=claro)
            self._cf = Cloudflare(token, url)
        return self._cf

    def por_que_no_aplica(self, servicio: str) -> str:
        """Vacío si Centinela puede crear reglas en el WAF de ese servicio; si no, el motivo."""
        s = self.cfg.servicios.get(servicio)
        if s is None:
            return "El servicio ya no está dado de alta."
        if s.waf != "cloudflare" or not s.zona:
            return "Crear la regla desde Centinela solo funciona con Cloudflare y con el dominio elegido."
        if not self.cfg.cloudflare.get("permitir_aplicar"):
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
        if s is None or s.waf != "cloudflare":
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
        cf = self.cloudflare(s.secreto_waf_env)
        secreto = {"secreto": s.secreto_waf_env} if s.secreto_waf_env else {}
        intento = {"pendiente": True, "zona": s.zona, "desde": int(time.time()), "persona": persona, **secreto}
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
        self.bd.marca_aplicada(pid, {**donde, **secreto}, persona)

    def _token_de(self, p: Mapping[str, Any]) -> str:
        secreto = str((p["aplicada"] or {}).get("secreto", ""))
        actual = self.cfg.servicios.get(p["servicio"])
        if not self.entorno.get(secreto) and actual:
            secreto = actual.secreto_waf_env
        return secreto

    def retira_vencidas(self) -> int:
        """Quita del WAF las reglas caducadas o rechazadas. Lo que falle se reintenta en cada ciclo."""
        return sum(not self.retira(p["id"]) for p in self.bd.por_retirar())

    def retira(self, pid: str) -> bool:
        """Falso si la regla debería quitarse y sigue puesta."""
        with DECISIONES.de(pid):
            p = self.bd.propuesta(pid)
            donde = p["aplicada"]
            if not donde or p["estado"] not in (CADUCADA, RECHAZADA):
                return True
            persona = (self.quien(pid, RECHAZADA) if p["estado"] == RECHAZADA else "") or "centinela"
            try:
                cf = self.cloudflare(self._token_de(p))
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
        zonas: dict[str, str] = {}
        if self.cfg.cloudflare.get("permitir_aplicar"):
            for s in self.cfg.servicios.values():
                if s.waf == "cloudflare" and s.zona and s.permite_aplicar:
                    zonas.setdefault(s.zona, s.secreto_waf_env)
        for p in self.bd.con_aplicada():
            if zona := p["aplicada"].get("zona"):
                zonas.setdefault(zona, self._token_de(p))
        fallos = 0
        for zona, secreto in zonas.items():
            try:
                self._reconcilia_zona(zona, secreto)
            except CentinelaError as e:
                fallos += 1
                log.error("no se han podido revisar las reglas de la zona %s: %s", zona, e)
        return fallos

    def _reconcilia_zona(self, zona: str, secreto: str) -> None:
        cf, vistas = self.cloudflare(secreto), set()
        for r in cf.reglas(zona):
            if not r["ref"].startswith(PREFIJO_REF):
                continue
            pid = r["ref"].removeprefix(PREFIJO_REF)
            vistas.add(pid)
            with DECISIONES.de(pid):
                self._concilia(cf, pid, r, secreto)
        for p in self.bd.con_aplicada():
            if p["aplicada"].get("zona") != zona or not p["aplicada"].get("pendiente") or p["id"] in vistas:
                continue
            with DECISIONES.de(p["id"]):
                donde = self.bd.propuesta(p["id"])["aplicada"] or {}
                if donde.get("pendiente") and time.time() - donde.get("desde", 0) >= GRACIA_APLICAR:
                    with self.bd.transaccion():
                        self.bd.apunta_aplicada(p["id"], None)
                        self.bd.anota(p["id"], "centinela", "no aplicada", "la regla no llegó a crearse")

    def _concilia(self, cf: Cloudflare, pid: str, r: Mapping[str, str], secreto: str) -> None:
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
                puesta = {k: r[k] for k in ("zona", "conjunto", "regla")}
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
        """``aprobar``, ``aplicar`` o ``rechazar``. Devuelve cuándo caduca si se aprueba."""
        self._decidible(usuario, pid)
        if accion == "rechazar":
            with DECISIONES.de(pid):
                self.bd.revisa(pid, RECHAZADA, usuario.nombre, motivo)
            self.retira(pid)
            return None
        if accion not in ("aprobar", "aplicar"):
            raise CentinelaError("acción desconocida")
        return self.aprueba(pid, usuario.nombre, motivo, aplicar=accion == "aplicar")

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
        if p["estado"] == RECHAZADA:  # ya la ha visto una persona: avisar ahora solo confunde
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

    # --- ciclo ---------------------------------------------------------------------

    def _fallo(self, nombre: str, e: Exception) -> None:
        if isinstance(e, CentinelaError):
            self.errores[nombre] = en_claro(e)
            log.error("%s: %s", nombre, e)
        else:  # sin el mensaje de la excepción: puede llevar dentro una cabecera con su secreto
            self.errores[nombre] = f"fallo inesperado ({type(e).__name__})"
            donde = "".join(traceback.format_tb(e.__traceback__))
            log.error("%s: fallo inesperado (%s)\n%s", nombre, type(e).__name__, donde)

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
        for s in self.cfg.servicios.values():
            if s.nombre in excluir:
                continue
            latido()
            seguidos, no_antes = self._espera.get(s.nombre, (0, 0.0))
            if time.monotonic() < no_antes:  # sigue contando como caído
                fallos += 1
                continue
            try:
                self._vigila(s, t)
                self.errores.pop(s.nombre, None)
                self._espera.pop(s.nombre, None)
            except Exception as e:  # un fallo con un cliente no puede dejar sin vigilar a los demás
                fallos += 1
                self._fallo(s.nombre, e)
                if not isinstance(e, VentanaError):  # ahí la fuente responde y hay que llegar a los intentos
                    seguidos += 1
                    pausa = min(3_600, 60 * 2 ** min(10, seguidos - 2)) if seguidos > 1 else 0
                    self._espera[s.nombre] = seguidos, time.monotonic() + pausa
        latido()
        fallos += self._aislado(
            "purgar lo antiguo", lambda: self.bd.purga_antiguo(t - self.cfg.retencion_dias * DIA, t)
        )
        fallos += self._aislado("caducar las reglas", lambda: self.bd.caduca_aprobadas(t))
        fallos += self._aislado("retirar las reglas vencidas", self.retira_vencidas)
        fallos += self._aislado("revisar las reglas del WAF", self.reconcilia)
        if avisar:
            fallos += self._aislado("avisar", lambda: int(bool(self.avisa())))
        for s in self.cfg.servicios.values():
            antes = t - (s.dias_base + 1) * DIA
            fallos += self._aislado("purgar el histórico", partial(self.bd.purga_servicio, s.nombre, antes))
        # lo de un servicio que hoy no está en la configuración se guarda mientras dure la retención
        fallos += self._aislado("purgar el histórico", lambda: self.bd.purga(t - self.cfg.retencion_dias * DIA))
        return fallos
