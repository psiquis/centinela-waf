"""Los WAF en los que Centinela puede crear reglas. Hoy solo Cloudflare.

Añadir otro es escribir una clase con estos cuatro métodos y darla de alta en ``APLICADORES``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from centinela.cloudflare import API, PERMISO_ESCRITURA, PERMISOS_LECTURA, ZONA, Cloudflare, Zona


class Aplicador(Protocol):
    def zonas(self) -> list[Zona]:
        """Los destinos que ve la credencial."""
        ...

    def reglas(self, destino: str) -> list[dict[str, str]]:
        """Las reglas que hay, cada una con ``ref``, ``descripcion`` y lo que haga falta para retirarla."""
        ...

    def aplica(self, destino: str, ref: str, expresion: str, accion: str, descripcion: str) -> dict[str, str]:
        """Crea la regla y devuelve dónde ha quedado, con la clave ``zona``."""
        ...

    def retira(self, donde: Mapping[str, str]) -> None: ...


@dataclass(frozen=True)
class Proveedor:
    nombre: str
    destino: re.Pattern[str]  # forma del identificador del destino (la clave «zona» del servicio)
    conexion: str  # tipo de conexión cuyo secreto sirve para escribir
    url: str
    permisos: tuple[str, ...]
    escritura: str
    crea: Callable[..., Aplicador]  # token, url y, desde la web, los destinos permitidos («red»)


APLICADORES: dict[str, Proveedor] = {
    "cloudflare": Proveedor(
        "Cloudflare", ZONA, "cloudflare", API, PERMISOS_LECTURA, PERMISO_ESCRITURA, Cloudflare
    ),
}  # fmt: skip
