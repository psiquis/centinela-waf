"""El ciclo completo: leer la ventana, decidir, guardar y avisar."""

from __future__ import annotations

import json
import logging
import os
import time
import traceback
from collections.abc import Container, Mapping
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from centinela import motor
from centinela.acceso import Usuario
from centinela.almacen import APROBADA, CADUCADA, DIA, RECHAZADA, Almacen
from centinela.avisos import Canal, Consola, crea_canales
from centinela.cloudflare import API, Analiticas, Cloudflare
from centinela.compiladores import ReglaCompilada, compila
from centinela.config import Config, Servicio
from centinela.errores import (
    CentinelaError,
    ConfigError,
    FuenteError,
    PermisoError,
    ServicioExternoError,
    en_claro,
)
from centinela.fuentes import Fuente, crea_fuente, renombra
from centinela.llm import LLM
from centinela.modelo import ConstructorVentana, Normalizador, Trafico
from centinela.motor import Resultado, analiza

log = logging.getLogger("centinela")
MAX_INVALIDOS = 0.05
MAX_NOTA = 2_000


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
        self.recarga(cfg)

    def recarga(self, cfg: Config, entorno: Mapping[str, str] | None = None) -> None:
        """Cambia el inventario o los secretos sin reabrir la base de datos. Si falla, se queda como estaba."""
        entorno = self.entorno if entorno is None else entorno
        llm = LLM(cfg.llm, entorno) if cfg.llm else None
        canales: list[Canal] = crea_canales(cfg.avisos, entorno)
        self.cfg, self.entorno, self.llm, self.canales = cfg, entorno, llm, canales
        self._cf: Cloudflare | None = None
        self._cf_propios: dict[str, Cloudflare] = {}
        self._fuentes: dict[str, Fuente] = {}
        self._norm = {n: Normalizador(s.rutas, s.tokens_ua) for n, s in cfg.servicios.items()}

    def fuente(self, s: Servicio) -> Fuente:
        if s.nombre not in self._fuentes:
            self._fuentes[s.nombre] = crea_fuente(s.fuente, self.entorno)
        return self._fuentes[s.nombre]

    # --- lectura -------------------------------------------------------------------

    def lee_ventana(self, s: Servicio, inicio: int, segundos: int | None = None) -> ConstructorVentana:
        """Lee la ventana entera o falla. Decidir con datos a medias es peor que no decidir."""
        c = ConstructorVentana(self._norm[s.nombre])
        try:
            for i, registro in enumerate(self.fuente(s).lee(inicio, inicio + (segundos or s.ventana_minutos * 60)), 1):
                if i > s.max_eventos:
                    raise FuenteError(
                        f"más de {s.max_eventos} registros en la ventana: agrúpalos en la consulta o sube max_eventos",
                        claro=f"Hay más de {s.max_eventos} registros en una ventana: agrúpalos en la consulta del SIEM.",
                    )
                c.agrega(renombra(registro, s.campos))
        except ServicioExternoError as e:
            raise FuenteError(str(e), claro=e.claro) from e
        total = c.validos + c.invalidos
        if not total:
            log.warning("%s: ventana %d sin registros, comprueba que el SIEM los recibe", s.nombre, inicio)
        if total and c.invalidos / total > MAX_INVALIDOS:
            raise FuenteError(f"{c.invalidos} de {total} registros sin método, ruta o estado: revisa los campos")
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
            # tras una parada larga se recupera como mucho un día: lo demás se carga con «cargar»
            desde = max(ultima + paso, fin - DIA) if ultima is not None else fin - paso
        hechas = self.bd.procesadas(s.nombre, desde, fin)
        return [t for t in range(desde, fin, paso) if t not in hechas]

    # --- decisión ------------------------------------------------------------------

    def carga_historico(self, s: Servicio, dias: int, ahora: int | None = None) -> int:
        """Rellena la línea base sin generar alertas."""
        ventanas = self.pendientes(s, ahora or int(time.time()), dias)
        fuente = self.fuente(s)
        if isinstance(fuente, Analiticas) and ventanas:
            return self._historico_de_golpe(s, fuente, ventanas)
        for i, inicio in enumerate(ventanas, 1):
            t = self.lee_ventana(s, inicio).trafico().agrega()
            with self.bd.transaccion():
                self.bd.guarda_ventana(s.nombre, inicio, t, "historico")
            if i % 50 == 0 or i == len(ventanas):
                log.info("%s: %d de %d ventanas cargadas", s.nombre, i, len(ventanas))
        return len(ventanas)

    def _historico_de_golpe(self, s: Servicio, fuente: Analiticas, ventanas: list[int]) -> int:
        """Las analíticas devuelven rangos largos con el minuto de cada grupo: mil consultas menos."""
        paso, faltan = s.ventana_minutos * 60, set(ventanas)
        por_ventana = {t: ConstructorVentana(self._norm[s.nombre]) for t in ventanas}
        try:
            for t, registro in fuente.lee_historico(ventanas[0], ventanas[-1] + paso):
                inicio = t // paso * paso
                if inicio in faltan:
                    por_ventana[inicio].agrega(renombra(registro, s.campos))
        except ServicioExternoError as e:
            raise FuenteError(str(e)) from e
        with self.bd.transaccion():
            for inicio, c in por_ventana.items():
                self.bd.guarda_ventana(s.nombre, inicio, c.trafico().agrega(), "historico")
        log.info("%s: %d ventanas cargadas", s.nombre, len(ventanas))
        return len(ventanas)

    def base_suficiente(self, s: Servicio, inicio: int) -> bool:
        hechas = len(self.bd.procesadas(s.nombre, inicio - s.dias_base * DIA, inicio))
        return hechas * s.ventana_minutos * 60 >= s.min_dias_base * DIA

    def procesa(self, s: Servicio, inicio: int) -> tuple[str, str | None]:
        """Decide sobre una ventana y lo guarda todo en la misma transacción."""
        completa = self.lee_ventana(s, inicio).trafico()
        resto, repetidas = self._aparta_conocido(s, completa)
        if not self.base_suficiente(s, inicio):
            res = Resultado(motor.BASE_INSUFICIENTE, motivo="faltan días de histórico")
        else:
            res = analiza(
                resto, self.bd.linea_base(s.nombre, inicio, s.dias_base),
                admitidas=s.admitidas, sensibles=s.sensibles, excepciones=s.excepciones, ajustes=s.ajustes,
            )  # fmt: skip
        fin = inicio + s.ventana_minutos * 60
        if res.decision == motor.CON_REGLA and self.bd.en_despliegue(s.nombre, inicio, fin):
            res.decision, res.regla, res.motivo = motor.SIN_REGLA, None, "hay un despliegue en curso"
        firma = json.dumps(sorted((x.campo, str(x.valor)) for x in res.saltos))
        alerta = res.decision in (motor.CON_REGLA, motor.SIN_REGLA)
        repetida = alerta and self.bd.repetida(s.nombre, firma, inicio - self.cfg.silencio_horas * 3600)
        opinion = None
        if alerta and not repetida and self.llm and s.usar_llm:
            try:
                opinion = self.llm.opina(res)
            except ServicioExternoError as e:
                log.warning("%s: aviso sin explicación del LLM: %s", s.nombre, e)
        datos = self._datos(res)
        if opinion:
            datos |= {"veredicto": opinion.veredicto, "explicacion": opinion.explicacion, "debate": opinion.debate}
            if opinion.veredicto == "benigno" and res.regla:
                datos |= {"regla_vetada": res.regla.dic(), "motivo": "el modelo cree que el tráfico es legítimo"}
                res.decision, res.regla = motor.SIN_REGLA, None
        pid = None
        with self.bd.transaccion():
            self.bd.guarda_ventana(s.nombre, inicio, completa.agrega(), res.decision)
            for r in repetidas:
                self.bd.vista_otra_vez(r, inicio)
            if repetida:
                self.bd.vista_otra_vez(repetida, inicio)
            elif alerta:
                veredicto = opinion.veredicto if opinion else None
                pid = self.bd.crea_propuesta(
                    s.nombre, inicio, res.decision, firma, res.regla, datos,
                    cliente=s.cliente, prioridad=prioridad(res.regla is not None, veredicto, res.senales),
                )  # fmt: skip
        return res.decision, pid

    def _aparta_conocido(self, s: Servicio, t: Trafico) -> tuple[Trafico, list[str]]:
        """Quita lo que ya cubre una propuesta abierta, para no avisar dos veces y ver lo que haya debajo."""
        vistas = []
        for p in self.bd.activas(s.nombre):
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

    def puede_aplicar(self, servicio: str) -> bool:
        s = self.cfg.servicios.get(servicio)
        return bool(s and s.waf == "cloudflare" and s.zona and self.cfg.cloudflare.get("permitir_aplicar"))

    def aprueba(self, pid: str, persona: str, motivo: str, horas: int | None = None, *, aplicar: bool = False) -> int:
        """Aprueba una regla y, si se pide, la crea en Cloudflare. Devuelve cuándo caduca."""
        p = self.bd.propuesta(pid)
        caduca = int(time.time()) + (horas or self.cfg.caducidad_horas) * 3600
        if aplicar and not self.puede_aplicar(p["servicio"]):
            raise CentinelaError(
                "aplicar solo funciona con Cloudflare y con permitir_aplicar = true",
                claro="Crear la regla desde Centinela solo funciona con Cloudflare y si el servidor lo tiene activado.",
            )
        # primero queda escrito quién lo ha decidido, y después se toca el WAF
        if p["estado"] == APROBADA and aplicar and not p["aplicada"]:
            caduca = p["caduca"]  # ya estaba aprobada y Cloudflare falló: solo falta crearla
        else:
            self.bd.revisa(pid, APROBADA, persona, motivo, caduca)
        if aplicar:
            s, regla = self.cfg.servicios[p["servicio"]], self.compila(p)
            assert regla is not None  # noqa: S101 - «revisa» no deja aprobar una alerta sin regla
            donde = self.cloudflare(s.secreto_waf_env).aplica(
                s.zona, f"centinela_{pid}", regla.cuerpo, regla.accion, f"Centinela {pid}, aprobada por {persona}"[:200]
            )
            if s.secreto_waf_env:  # hace falta para retirarla aunque luego se dé de baja al cliente
                donde["secreto"] = s.secreto_waf_env
            self.bd.marca_aplicada(pid, donde)
        return caduca

    def retira_vencidas(self) -> int:
        """Quita del WAF las reglas caducadas o rechazadas. Lo que falle se reintenta en cada ciclo."""
        fallos = 0
        for p in self.bd.por_retirar():
            try:
                secreto = p["aplicada"].get("secreto", "")
                actual = self.cfg.servicios.get(p["servicio"])
                if not self.entorno.get(secreto) and actual:
                    secreto = actual.secreto_waf_env
                self.cloudflare(secreto).retira(p["aplicada"])
                self.bd.marca_aplicada(p["id"], None)
                log.info("%s: regla %s retirada del WAF", p["servicio"], p["id"])
            except CentinelaError as e:
                fallos += 1
                log.error("la regla %s sigue en el WAF: %s", p["id"], e)
        return fallos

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
            self.bd.revisa(pid, RECHAZADA, usuario.nombre, motivo)
            self.retira_vencidas()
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
                fuera.append((clave_canal("cliente", cfg), crea_canales([cfg], self.entorno)[0]))
            except CentinelaError as e:
                fuera.append((clave_canal("cliente", cfg), en_claro(e)))
            except (OSError, ValueError) as e:
                fuera.append((clave_canal("cliente", cfg), f"configuración no válida ({type(e).__name__})"))
        return fuera

    def _entrega(self, p: Mapping[str, Any]) -> bool:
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
            error = canal if isinstance(canal, str) else _envia(canal, p, regla)
            if error:
                completo = False
                self.bd.anota_fallo_aviso(p["cliente"], clave, error)
                log.error("aviso %s sin enviar por %s, se reintentará: %s", p["id"], clave, error)
            else:
                self.bd.marca_entrega(p["id"], clave)
                self.bd.quita_fallo_aviso(p["cliente"], clave)
        return completo

    def avisa(self) -> int:
        """Envía lo pendiente. Lo que falle se reintenta en el siguiente ciclo, solo en el canal que falló."""
        fallos = 0
        for p in self.bd.sin_avisar():
            if p["servicio"] not in self.cfg.servicios:
                continue
            if self._entrega(p):
                self.bd.marca_avisada(p["id"])
            else:
                fallos += 1
        return fallos

    def ciclo(self, ahora: int | None = None, excluir: Container[str] = ()) -> int:
        """Una pasada por todos los servicios. Devuelve cuántos han fallado."""
        t = ahora or int(time.time())
        fallos = 0
        for s in self.cfg.servicios.values():
            if s.nombre in excluir:
                continue
            try:
                for inicio in self.pendientes(s, t):
                    decision, pid = self.procesa(s, inicio)
                    log.info("%s: ventana %d, %s%s", s.nombre, inicio, decision, f" ({pid})" if pid else "")
                self.errores.pop(s.nombre, None)
            except CentinelaError as e:
                fallos += 1
                self.errores[s.nombre] = en_claro(e)
                log.error("%s: %s", s.nombre, e)
            except Exception as e:  # un fallo imprevisto con un cliente no puede dejar sin vigilar a los demás
                fallos += 1
                # sin el mensaje de la excepción: puede llevar dentro una cabecera con su secreto
                self.errores[s.nombre] = f"fallo inesperado ({type(e).__name__})"
                donde = "".join(traceback.format_tb(e.__traceback__))
                log.error("%s: fallo inesperado (%s)\n%s", s.nombre, type(e).__name__, donde)
        self.bd.purga_antiguo(t - self.cfg.retencion_dias * DIA, t)
        self.bd.caduca_aprobadas(t)
        fallos += self.retira_vencidas()
        fallos += bool(self.avisa())
        if self.cfg.servicios:
            self.bd.purga(t - (max(s.dias_base for s in self.cfg.servicios.values()) + 1) * DIA)
        return fallos
