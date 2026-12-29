"""Cerrojos por clave: una decisión sobre una propuesta, o una escritura en una zona, no espera por las demás."""

from __future__ import annotations

import threading
import time
from collections.abc import Hashable, Iterator
from contextlib import contextmanager


class Cerrojos:
    def __init__(self) -> None:
        self._guarda = threading.Condition()
        self._vivos: dict[Hashable, tuple[threading.RLock, int]] = {}  # cerrojo y cuántos lo usan o esperan

    @contextmanager
    def de(self, clave: Hashable) -> Iterator[None]:
        with self._guarda:
            cerrojo, usos = self._vivos.get(clave) or (threading.RLock(), 0)
            self._vivos[clave] = cerrojo, usos + 1
        try:
            with cerrojo:
                yield
        finally:
            with self._guarda:
                cerrojo, usos = self._vivos[clave]
                if usos > 1:
                    self._vivos[clave] = cerrojo, usos - 1
                else:
                    del self._vivos[clave]
                    self._guarda.notify_all()

    def espera(self, segundos: float) -> bool:
        """Aguarda a que no quede ninguno en uso. Falso si se acaba el plazo."""
        limite = time.monotonic() + segundos
        with self._guarda:
            while self._vivos:
                queda = limite - time.monotonic()
                if queda <= 0:
                    return False
                self._guarda.wait(queda)
        return True
