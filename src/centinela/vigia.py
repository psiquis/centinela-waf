"""Lo que comparte el servidor entre peticiones: la configuración al día y el hilo que vigila."""

from __future__ import annotations

import logging
import threading
import time
import traceback
from pathlib import Path
from typing import Any

from centinela.almacen import Almacen
from centinela.config import Config, Servicio, lee_secretos
from centinela.errores import CentinelaError, en_claro
from centinela.inventario import config_soc
from centinela.servicio import Centinela

log = logging.getLogger("centinela")
PAUSA = 60
MAX_FALLOS_CARGA = 3
_INVENTARIO = (
    "SELECT * FROM clientes ORDER BY id",
    "SELECT * FROM conexiones ORDER BY cliente, id",
    "SELECT * FROM servicios ORDER BY cliente, id",
)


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

    def secretos_leidos(self) -> dict[str, str]:
        return self._actual[1] if self._actual else {}

    def abre(self) -> Almacen:
        return Almacen(self.base.base_datos)

    def lee(self, bd: Almacen) -> tuple[Config, dict[str, str]]:
        with self.cerrojo:
            filas = tuple(tuple(tuple(f) for f in bd.bd.execute(q)) for q in _INVENTARIO)
            s = self.secretos.stat() if self.secretos.exists() else None
            firma = (filas, s and (s.st_mtime_ns, s.st_size, s.st_ino, s.st_mode))
            if self._actual is None or firma != self._firma:
                self._actual = config_soc(self.base, bd), lee_secretos(self.ruta)
                self._firma = firma
            return self._actual


class Vigia:
    """Carga el histórico de lo nuevo y ejecuta el ciclo, fuera de las peticiones web."""

    def __init__(self, configuracion: Configuracion, *, hasta_demo: int | None = None):
        self.configuracion, self.hasta_demo = configuracion, hasta_demo
        self.servicios: dict[str, Servicio] = {}
        self.cargando: frozenset[str] = frozenset()
        self.errores: dict[str, str] = {}
        self.despierta, self._para = threading.Event(), threading.Event()
        self._hilo = threading.Thread(target=self._bucle, name="vigia", daemon=True)
        self._c: Centinela | None = None
        self._listos: set[str] = set()
        self._avance: dict[str, tuple[int, int]] = {}  # servicio -> (hasta cuándo, días ya cargados)
        self._fallos: dict[str, int] = {}

    def arranca(self) -> None:
        self._hilo.start()

    def para(self, espera: float = 30) -> None:
        self._para.set()
        self.despierta.set()
        if self._hilo.is_alive():
            self._hilo.join(espera)

    def vivo(self) -> bool:
        return self._hilo.is_alive()

    def _bucle(self) -> None:
        bd = self.configuracion.abre()
        try:
            while not self._para.is_set():
                pausa: float = PAUSA
                try:
                    pausa = self.pasada(bd)
                except CentinelaError as e:
                    log.error("ciclo fallido: %s", e)
                except Exception as e:  # el hilo sobrevive, y «salud» avisa si deja de avanzar
                    donde = "".join(traceback.format_tb(e.__traceback__))
                    log.error("ciclo fallido (%s)\n%s", type(e).__name__, donde)
                if pausa:
                    self.despierta.wait(pausa)
                    self.despierta.clear()
        finally:
            bd.cierra()

    def _centinela(self, bd: Almacen) -> Centinela:
        cfg, entorno = self.configuracion.lee(bd)
        if self._c is None:
            self._c = Centinela(cfg, entorno, almacen=bd, consola=False)
        elif cfg is not self._c.cfg or entorno is not self._c.entorno:
            self._c.recarga(cfg, entorno)
        return self._c

    def pasada(self, bd: Almacen) -> float:
        """Un día más de histórico para cada servicio nuevo y un ciclo para el resto. Devuelve la pausa."""
        c = self._centinela(bd)
        nombres = set(c.cfg.servicios)
        self.servicios = dict(c.cfg.servicios)
        self._listos &= nombres
        self._avance = {k: v for k, v in self._avance.items() if k in nombres}
        pendientes = [s for s in c.cfg.servicios.values() if s.nombre not in self._listos]
        self.cargando = frozenset(s.nombre for s in pendientes)
        seguir = False
        for s in pendientes:
            if self._para.is_set():
                return 0
            seguir |= self._carga(c, s)
        self.cargando = self.cargando - self._listos
        c.ciclo(excluir=self.cargando)
        self.errores = {**{k: v for k, v in self.errores.items() if k in self.cargando}, **c.errores}
        return 0 if seguir else PAUSA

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
        hasta, dias = self._avance[s.nombre]
        try:
            # de un día en un día: un histórico grande no deja sin vigilar a los demás
            c.carga_historico(s, dias + 1, hasta)
        except Exception as e:
            self._falla(s.nombre, e)
            return False
        self._fallos.pop(s.nombre, None)
        self.errores.pop(s.nombre, None)
        self._avance[s.nombre] = (hasta, dias + 1)
        if dias + 1 >= s.dias_base:
            self._listos.add(s.nombre)
            return False
        return True

    def _falla(self, nombre: str, e: Exception) -> None:
        texto = en_claro(e) if isinstance(e, CentinelaError) else f"fallo inesperado ({type(e).__name__})"
        self.errores[nombre] = f"no se puede cargar el histórico: {texto}"
        log.error("%s: %s", nombre, self.errores[nombre])
        self._fallos[nombre] = self._fallos.get(nombre, 0) + 1
        if self._fallos[nombre] >= MAX_FALLOS_CARGA:  # se vigila con lo que haya
            self._listos.add(nombre)
