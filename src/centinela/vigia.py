"""Lo que comparte el servidor entre peticiones: la configuración al día y los hilos de fondo."""

from __future__ import annotations

import logging
import threading
import time
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from centinela.almacen import Almacen
from centinela.config import Config, Servicio, lee_secretos
from centinela.errores import CentinelaError, en_claro
from centinela.inventario import config_soc
from centinela.servicio import Centinela

log = logging.getLogger("centinela")
PAUSA = 60
PAUSA_AVISOS = 10
MAX_FALLOS_CARGA = 3  # después se vigila con lo que haya, sin dejar de reintentar
MAX_OCIOSAS = 16  # conexiones abiertas que se guardan para la siguiente petición
SIN_PASADA = 900  # segundos sin completar una pasada a partir de los cuales el vigía se da por parado


class Configuracion:
    """La configuración del SOC, rehecha solo cuando cambian el inventario o los secretos."""

    def __init__(self, ruta: Path, base: Config):
        self.ruta, self.base = ruta, base
        self.secretos = ruta.with_name("secretos.env")
        self.dir_ca = ruta.resolve().with_name("ca")
        # quien escribe un secreto y su conexión lo toma: nadie ve una mitad sin la otra
        self.cerrojo = threading.RLock()
        self._firma: Any = None
        self._actual: tuple[Config, dict[str, str]] | None = None
        self._ociosas: list[Almacen] = []
        self._guarda = threading.Lock()

    def secretos_leidos(self) -> dict[str, str]:
        return self._actual[1] if self._actual else {}

    def abre(self) -> Almacen:
        return Almacen(self.base.base_datos)

    @contextmanager
    def presta(self) -> Iterator[Almacen]:
        """Una conexión para una petición. Abrirlas cuesta: se reutilizan."""
        with self._guarda:
            bd = self._ociosas.pop() if self._ociosas else None
        bd = bd or Almacen(self.base.base_datos, compartible=True)
        try:
            yield bd
        except BaseException:
            bd.cierra()
            raise
        with self._guarda:
            if len(self._ociosas) < MAX_OCIOSAS and not bd.bd.in_transaction:
                self._ociosas.append(bd)
                return
        bd.cierra()

    def cierra(self) -> None:
        with self._guarda:
            ociosas, self._ociosas = self._ociosas, []
        for bd in ociosas:
            bd.cierra()

    def lee(self, bd: Almacen) -> tuple[Config, dict[str, str]]:
        with self.cerrojo:
            # el contador lo suben los disparadores de la base: no hace falta comparar el inventario entero
            s = self.secretos.stat() if self.secretos.exists() else None
            firma = (bd.ajuste("inventario"), s and (s.st_mtime_ns, s.st_size, s.st_ino, s.st_mode))
            if self._actual is None or firma != self._firma:
                self._actual = config_soc(self.base, bd), lee_secretos(self.ruta)
                self._firma = firma
            return self._actual


class Vigia:
    """Carga el histórico de lo nuevo y ejecuta el ciclo, fuera de las peticiones web.

    Los avisos salen por otro hilo: un canal que no contesta no puede retrasar la vigilancia.
    """

    def __init__(self, configuracion: Configuracion, *, hasta_demo: int | None = None):
        self.configuracion, self.hasta_demo = configuracion, hasta_demo
        self.servicios: dict[str, Servicio] = {}
        self.cargando: frozenset[str] = frozenset()
        self.errores: dict[str, str] = {}
        self.notas: dict[str, str] = {}  # lo que conviene saber de un servicio sin ser un fallo
        self.despierta, self._para = threading.Event(), threading.Event()
        self._hay_avisos = threading.Event()
        self._hilo = threading.Thread(target=self._bucle, name="vigia", daemon=True)
        self._cartero = threading.Thread(target=self._reparte, name="avisos", daemon=True)
        self._c: Centinela | None = None
        self._listos: set[str] = set()  # histórico completo
        self._avance: dict[str, tuple[int, int]] = {}  # servicio -> (hasta cuándo, días ya cargados)
        self._fallos: dict[str, tuple[int, float]] = {}  # carga de histórico: (fallos seguidos, no antes de)
        self._huecos: set[str] = set()  # ya mirado si hubo una parada larga
        self._recargas: set[str] = set()
        self._latido = time.monotonic()  # última pasada completa, o el arranque

    def arranca(self) -> None:
        self._latido = time.monotonic()
        self._hilo.start()
        self._cartero.start()

    def para(self, espera: float = 30) -> None:
        self._para.set()
        self.despierta.set()
        self._hay_avisos.set()
        limite = time.monotonic() + espera
        for hilo in (self._hilo, self._cartero):
            if hilo.is_alive():
                hilo.join(max(0.1, limite - time.monotonic()))

    def vivo(self) -> bool:
        """En marcha y avanzando: un hilo atascado cuenta como parado."""
        return self._hilo.is_alive() and self._cartero.is_alive() and time.monotonic() - self._latido < SIN_PASADA

    def pide_recarga(self, nombre: str) -> None:
        self._recargas.add(nombre)
        self.despierta.set()

    def _bucle(self) -> None:
        bd = self.configuracion.abre()
        try:
            while not self._para.is_set():
                pausa: float = PAUSA
                try:
                    pausa = self.pasada(bd)
                    self._latido = time.monotonic()
                except CentinelaError as e:
                    log.error("ciclo fallido: %s", e)
                except Exception as e:  # el hilo sobrevive, y «salud» avisa si deja de avanzar
                    donde = "".join(traceback.format_tb(e.__traceback__))
                    log.error("ciclo fallido (%s)\n%s", type(e).__name__, donde)
                self._hay_avisos.set()
                if pausa:
                    self.despierta.wait(pausa)
                    self.despierta.clear()
        finally:
            if self._c:
                self._c.detiene()
            bd.cierra()

    def _reparte(self) -> None:
        bd = self.configuracion.abre()
        cartero: Centinela | None = None
        try:
            while not self._para.is_set():
                try:
                    cartero = self._al_dia(cartero, bd)
                    cartero.avisa()
                    cartero.reenvia_auditoria()
                except CentinelaError as e:
                    log.error("no se han podido repartir los avisos: %s", e)
                except Exception as e:
                    donde = "".join(traceback.format_tb(e.__traceback__))
                    log.error("no se han podido repartir los avisos (%s)\n%s", type(e).__name__, donde)
                self._hay_avisos.wait(PAUSA_AVISOS)
                self._hay_avisos.clear()
        finally:
            bd.cierra()

    def _al_dia(self, c: Centinela | None, bd: Almacen) -> Centinela:
        cfg, entorno = self.configuracion.lee(bd)
        if c is None:
            c = Centinela(cfg, entorno, almacen=bd, consola=False)
        elif cfg is not c.cfg or entorno is not c.entorno:
            c.recarga(cfg, entorno)
        c.trabajadores = cfg.trabajadores
        return c

    def pasada(self, bd: Almacen) -> float:
        """Un día más de histórico para cada servicio nuevo y un ciclo para el resto. Devuelve la pausa."""
        c = self._c = self._al_dia(self._c, bd)
        c.parar = self._para.is_set
        nombres = set(c.cfg.servicios)
        self.servicios = dict(c.cfg.servicios)
        self._listos &= nombres
        self._huecos &= nombres
        self._avance = {k: v for k, v in self._avance.items() if k in nombres}
        self._fallos = {k: v for k, v in self._fallos.items() if k in nombres}
        sin_rellenar = self._rellena(c)  # antes que nada: cargar o analizar taparía el hueco
        pendientes = [s for s in c.cfg.servicios.values() if s.nombre not in self._listos]
        self.cargando = self._sin_base(pendientes)
        seguir = False
        for s in pendientes:
            if self._para.is_set():
                return 0
            seguir |= self._carga(c, s)
        self.cargando = self._sin_base([s for s in pendientes if s.nombre not in self._listos])
        self._recarga_historicos(c)
        c.parar = self._para.is_set
        c.ciclo(excluir=self.cargando | sin_rellenar, avisar=not self._cartero.is_alive())
        fallidos = {k: v for k, v in self.errores.items() if k in self._fallos}
        self.errores = {**c.errores, **fallidos}
        return 0 if seguir else PAUSA

    def _sin_base(self, pendientes: list[Servicio]) -> frozenset[str]:
        """Los que todavía no se vigilan: se espera a su histórico mientras no esté fallando."""
        return frozenset(s.nombre for s in pendientes if self._fallos.get(s.nombre, (0, 0))[0] < MAX_FALLOS_CARGA)

    def _rellena(self, c: Centinela) -> frozenset[str]:
        """Al arrancar, el hueco de una parada larga. Devuelve los que aún no se pueden analizar."""
        fuera = set()
        for s in c.cfg.servicios.values():
            if s.nombre in self._huecos:
                continue
            ahora = int(time.time())
            hueco = c.hueco(s, ahora)
            try:
                c.rellena(s, ahora)
            except Exception as e:
                self._falla(s.nombre, e)
                if self._fallos[s.nombre][0] < MAX_FALLOS_CARGA:
                    fuera.add(s.nombre)
                    continue
            else:
                self._fallos.pop(s.nombre, None)
            self._huecos.add(s.nombre)
            if hueco:
                horas = len(hueco) * s.ventana_minutos // 60
                self.notas[s.nombre] = f"Hubo una parada: {horas} horas se han cargado como histórico sin analizar."
        return frozenset(fuera)

    def _recarga_historicos(self, c: Centinela) -> None:
        for nombre in list(self._recargas):
            s = c.cfg.servicios.get(nombre)
            if s is None:
                self._recargas.discard(nombre)
                continue
            try:
                hechas, quedan = c.recarga_historico(s)
            except Exception as e:
                self._recargas.discard(nombre)
                self._falla(nombre, e)
                continue
            log.info("%s: %d ventanas del histórico recargadas, quedan %d", nombre, hechas, quedan)
            if not quedan or not hechas:
                self._recargas.discard(nombre)

    def _hasta(self, c: Centinela, s: Servicio) -> int:
        """Solo se carga lo anterior a lo que ya hay: lo posterior lo tiene que analizar el ciclo."""
        primera = c.bd.primera_ventana(s.nombre)
        if primera is not None:
            return primera + s.retraso_minutos * 60
        if self.hasta_demo is not None:  # en la demo, el ataque queda justo fuera del histórico
            return self.hasta_demo + s.retraso_minutos * 60
        return int(time.time()) - s.ventana_minutos * 60

    def _carga(self, c: Centinela, s: Servicio) -> bool:
        """Verdadero si queda histórico que cargar sin esperar."""
        if s.nombre not in self._avance:
            if c.base_suficiente(s, int(time.time())):
                self._listos.add(s.nombre)
                return False
            self._avance[s.nombre] = (self._hasta(c, s), 0)
        if time.monotonic() < self._fallos.get(s.nombre, (0, 0))[1]:
            return False
        hasta, dias = self._avance[s.nombre]
        limite = time.monotonic() + c.cfg.plazo_servicio_segundos
        c.parar = lambda: self._para.is_set() or time.monotonic() > limite
        try:
            # de un día en un día: un histórico grande no deja sin vigilar a los demás
            c.carga_historico(s, dias + 1, hasta)
            entero = not c.pendientes(s, hasta, dias + 1)
        except Exception as e:
            self._falla(s.nombre, e)
            return False
        self._fallos.pop(s.nombre, None)
        self.errores.pop(s.nombre, None)
        if not entero:
            return True
        self._avance[s.nombre] = (hasta, dias + 1)
        if dias + 1 >= s.dias_base:
            self._listos.add(s.nombre)
            return False
        return True

    def _falla(self, nombre: str, e: Exception) -> None:
        texto = en_claro(e) if isinstance(e, CentinelaError) else f"fallo inesperado ({type(e).__name__})"
        self.errores[nombre] = f"no se puede cargar el histórico: {texto}"
        veces = self._fallos.get(nombre, (0, 0))[0] + 1
        espera = min(3_600, 30 * 2 ** min(10, veces - 1))
        self._fallos[nombre] = veces, time.monotonic() + espera
        log.error("%s: %s (intento %d, el siguiente en %d s)", nombre, self.errores[nombre], veces, espera)
