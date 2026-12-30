"""Tipos comunes: normalización de eventos, regla neutra y tabla de tráfico.

La regla se define con las mismas operaciones que sabe ejecutar un WAF (igualdad,
"contiene" y "empieza por"). Así, lo que se prueba contra el histórico es exactamente
lo que después se traduce al dialecto de cada fabricante.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar
from urllib.parse import unquote

import numpy as np

CAMPOS = ("ja4", "asn", "ua", "metodo", "ruta")  # la IP no está a propósito
CAMPOS_GUARDADOS = ("ja4", "asn", "ua", "metodo", "ruta")  # en el orden de las columnas de la tabla
METODOS = frozenset(("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"))
JA4 = re.compile(r"[a-z][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}")
RUTA = re.compile(r"/[A-Za-z0-9._~/-]{0,127}")
TOKEN_UA = re.compile(r"[A-Za-z0-9._/-]{3,40}")
ESTATICO = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|mp4)$", re.IGNORECASE)

# acciones del WAF que significan que la petición ya se ha parado; se comparan en minúsculas y sin signos
MITIGADAS = frozenset((
    "block", "blocked", "deny", "denied", "drop", "reject", "rejected", "challenge", "jschallenge",
    "managedchallenge", "captcha", "connectionclose", "tarpit",
))  # fmt: skip
CAMPOS_EVENTO = ("ip", "asn", "ja4", "ua", "metodo", "ruta", "estado", "accion_waf")
OBLIGATORIOS = ("metodo", "ruta", "estado")

# Trozos de User-Agent que se pueden usar en una regla. Es una lista cerrada: el texto que
# escribe el cliente nunca llega a una regla, a un aviso ni al LLM.
TOKENS_UA = (
    "Chrome/", "HeadlessChrome/", "Safari/", "Firefox/", "Edg/", "OPR/", "CriOS/", "FxiOS/",
    "Googlebot", "bingbot", "curl/", "Wget/", "python-requests/", "python-httpx/", "aiohttp/",
    "Go-http-client/", "okhttp/", "axios/", "node-fetch", "Java/", "Scrapy/", "PostmanRuntime/",
    "CFNetwork/", "Dart/", "libwww-perl/",
)  # fmt: skip


@dataclass(frozen=True)
class Regla:
    """Conjunción de una a cinco condiciones, independiente del fabricante."""

    condiciones: tuple[tuple[str, str | int], ...]

    @classmethod
    def de(cls, datos: Mapping[str, Any]) -> Regla:
        """Valida cada valor: de aquí salen textos que alguien pegará en un WAF."""
        if not datos:
            raise ValueError("una regla necesita al menos una condición")
        limpias: list[tuple[str, str | int]] = []
        for campo in sorted(datos, key=lambda c: CAMPOS.index(c) if c in CAMPOS else -1):
            v = datos[campo]
            valido = (
                (campo == "ja4" and isinstance(v, str) and JA4.fullmatch(v))
                or (campo == "asn" and type(v) is int and 0 < v < 2**32)
                or (campo == "ua" and isinstance(v, str) and TOKEN_UA.fullmatch(v))
                or (campo == "metodo" and v in METODOS)
                or (campo == "ruta" and isinstance(v, str) and RUTA.fullmatch(v))
            )
            if not valido:
                raise ValueError(f"condición no válida: {campo}={v!r}")
            limpias.append((campo, v))
        return cls(tuple(limpias))

    def dic(self) -> dict[str, str | int]:
        return dict(self.condiciones)

    @property
    def huella(self) -> str:
        return hashlib.sha256(json.dumps(self.condiciones).encode()).hexdigest()[:16]

    def __str__(self) -> str:
        signo = {"ua": "contiene", "ruta": "empieza por"}
        return " y ".join(f"{c} {signo.get(c, '=')} {v}" for c, v in self.condiciones)


class Normalizador:
    """Convierte un registro del SIEM en los valores que entiende el motor."""

    def __init__(self, rutas: Iterable[str], tokens_extra: Iterable[str] = ()):
        self.rutas = sorted(set(rutas), key=lambda r: (-len(r), r))
        self.tokens = tuple(dict.fromkeys((*TOKENS_UA, *tokens_extra)))
        self._ua: dict[str, str] = {}

    @property
    def huella(self) -> str:
        """Identifica cómo agrupa: dos históricos con huellas distintas no son comparables."""

        def resume(valores: Iterable[str]) -> str:
            return hashlib.sha256(json.dumps(sorted(valores)).encode()).hexdigest()[:8]

        return f"r:{resume(self.rutas)}|u:{resume(self.tokens)}"

    def grupo_ruta(self, ruta: str) -> str:
        """El prefijo conocido más largo. Vacío si la ruta no empieza por ninguno."""
        return next((p for p in self.rutas if ruta.startswith(p)), "")

    def grupo_ua(self, ua: str) -> str:
        """Los tokens conocidos que contiene, separados por barras verticales."""
        if ua not in self._ua:
            if len(self._ua) > 50_000:  # el atacante puede rotarlo sin fin
                self._ua.clear()
            dentro = [t for t in self.tokens if t in ua]
            self._ua[ua] = "|" + "|".join(dentro) + "|" if dentro else ""
        return self._ua[ua]


@dataclass
class Trafico:
    """Tabla por columnas. Vacío o cero significa "desconocido" y nunca forma parte de una regla."""

    ja4: np.ndarray
    asn: np.ndarray
    ua: np.ndarray
    metodo: np.ndarray
    ruta: np.ndarray
    n: np.ndarray
    e4xx: np.ndarray
    sondeo: np.ndarray
    estaticos: np.ndarray
    n_hora: np.ndarray | None = None  # solo línea base: peticiones a la misma hora del día
    n_par: np.ndarray | None = None  # solo línea base: peticiones de los días pares, para validar fuera de muestra
    n_semana: np.ndarray | None = None  # solo línea base: peticiones del mismo día de la semana
    ip: np.ndarray | None = None  # solo ventana, nunca se guarda
    ruta_completa: np.ndarray | None = None  # solo ventana, nunca se guarda
    estado: np.ndarray | None = None  # solo ventana
    conocido: np.ndarray | None = None  # solo ventana: 1 si es de un actor conocido
    _mascaras: dict[tuple[str, str | int], np.ndarray] = field(default_factory=dict, repr=False)
    _BASICAS: ClassVar[tuple[str, ...]] = (*CAMPOS_GUARDADOS, "n", "e4xx", "sondeo", "estaticos")

    @property
    def total(self) -> int:
        return int(self.n.sum())

    def reparto(self, campo: str, pesos: np.ndarray | None = None) -> dict[Any, int]:
        """Peticiones de cada valor del campo. Cuenta de una pasada: no crea una máscara por valor."""
        col = getattr(self, campo)
        if not len(col):
            return {}
        unicos, inverso = np.unique(col if col.dtype != object else col.astype(str), return_inverse=True)
        sumas = np.bincount(inverso, weights=self.n if pesos is None else pesos, minlength=len(unicos))
        return dict(zip(unicos.tolist(), sumas.astype(np.int64).tolist(), strict=True))

    def condicion(self, campo: str, valor: str | int) -> np.ndarray:
        clave = (campo, valor)
        if clave not in self._mascaras:
            col = getattr(self, campo)
            if campo in ("ua", "ruta"):
                # pocos valores distintos: se compara el texto una vez por valor
                aguja = f"|{valor}|"
                unicos, inverso = np.unique(col.astype(str), return_inverse=True)
                si = [aguja in u if campo == "ua" else u.startswith(str(valor)) for u in unicos]
                self._mascaras[clave] = np.array(si, dtype=bool)[inverso]
            else:
                self._mascaras[clave] = np.asarray(col == valor, dtype=bool)
        return self._mascaras[clave]

    def mascara(self, regla: Regla | Mapping[str, str | int]) -> np.ndarray:
        dic = regla.dic() if isinstance(regla, Regla) else regla
        m = np.ones(len(self.n), dtype=bool)
        for campo, valor in dic.items():
            m &= self.condicion(campo, valor)
        return m

    def filtra(self, m: np.ndarray) -> Trafico:
        def corta(col: np.ndarray | None) -> np.ndarray | None:
            return None if col is None else col[m]

        return Trafico(
            self.ja4[m], self.asn[m], self.ua[m], self.metodo[m], self.ruta[m], self.n[m],
            self.e4xx[m], self.sondeo[m], self.estaticos[m],
            corta(self.n_hora), corta(self.n_par), corta(self.n_semana), corta(self.ip), corta(self.ruta_completa),
            corta(self.estado), corta(self.conocido),
        )  # fmt: skip

    def agrega(self) -> Trafico:
        """Una fila por combinación de campos, sin IP ni rutas completas."""
        grupos: dict[tuple[Any, ...], list[int]] = {}
        claves = zip(
            self.ja4.tolist(), self.asn.tolist(), self.ua.tolist(),
            self.metodo.tolist(), self.ruta.tolist(), strict=True,
        )  # fmt: skip
        cuentas = zip(self.n.tolist(), self.e4xx.tolist(), self.sondeo.tolist(), self.estaticos.tolist(), strict=True)
        for clave, valores in zip(claves, cuentas, strict=True):
            fila = grupos.setdefault(clave, [0, 0, 0, 0])
            for i, v in enumerate(valores):
                fila[i] += v
        return Trafico.de_filas([(*k, *v) for k, v in grupos.items()])

    @classmethod
    def de_filas(cls, filas: list[tuple[Any, ...]]) -> Trafico:
        """Filas (ja4, asn, ua, metodo, ruta, n, e4xx, sondeo, estaticos[, n_hora[, ip, ruta, estado, conocido]])."""
        ancho = len(filas[0]) if filas else 9
        cols: list[Any] = list(zip(*filas, strict=True)) if filas else [()] * ancho
        enteros = {1, 5, 6, 7, 8, 9, 12, 13}
        arr: list[Any] = [np.array(c, dtype=np.int64 if i in enteros else object) for i, c in enumerate(cols)]
        nombres = (*cls._BASICAS, "n_hora", "ip", "ruta_completa", "estado", "conocido")
        return cls(**dict(zip(nombres, arr, strict=False)))

    def filas(self) -> list[tuple[Any, ...]]:
        cols = (self.ja4, self.asn, self.ua, self.metodo, self.ruta, self.n, self.e4xx, self.sondeo, self.estaticos)
        return list(zip(*(c.tolist() for c in cols), strict=True))


def _camino(ruta: str) -> str:
    """La ruta sola: algunos logs traen la URL entera (balanceadores) o sin la barra inicial (Akamai)."""
    if ruta.startswith(("http://", "https://")):
        ruta = "/" + ruta.split("//", 1)[1].partition("/")[2]
    ruta = ruta.split("?", 1)[0]
    return ruta if ruta.startswith("/") or ruta == "*" else "/" + ruta


def es_actor(actor: Mapping[str, Any], asn: int, ua: str) -> bool:
    """Todo lo que el actor tenga puesto tiene que coincidir. Sin nada puesto no coincide con nadie."""
    quiere_asn, quiere_ua = actor.get("asn") or 0, str(actor.get("ua") or "")
    if not quiere_asn and not quiere_ua:
        return False
    return (not quiere_asn or asn == quiere_asn) and (not quiere_ua or quiere_ua.lower() in ua.lower())


class ConstructorVentana:
    """Acumula eventos ya normalizados y cuenta los que no se han podido leer.

    Lo que el WAF ya ha bloqueado o desafiado se cuenta aparte y no entra en la tabla: ni es un error
    del visitante ni hace falta una regla para pararlo.
    """

    def __init__(
        self,
        normalizador: Normalizador,
        *,
        actores: Sequence[Mapping[str, Any]] = (),
        agregado: bool = False,
    ):
        """``agregado`` suma sobre la marcha, sin guardar IP ni rutas: para cargar histórico."""
        self.norm = normalizador
        self.actores = actores
        self.filas: list[tuple[Any, ...]] = []
        self._sumas: dict[tuple[Any, ...], list[int]] | None = {} if agregado else None
        self.leidos = 0
        self.validos = 0
        self.invalidos = 0
        self.sin_ja4 = 0
        self.sin_asn = 0
        self.e5xx = 0
        self.mitigadas = 0
        self.conocidos: dict[int, int] = {}  # posición del actor -> peticiones
        self.ausentes: dict[str, int] = dict.fromkeys(CAMPOS_EVENTO, 0)  # registros sin cada campo

    def agrega(self, ev: Mapping[str, Any]) -> None:
        self.leidos += 1
        for campo in CAMPOS_EVENTO:
            if ev.get(campo) in (None, ""):
                self.ausentes[campo] += 1
        try:
            n = int(ev.get("n") or 1)
            estado = int(ev["estado"])
            # un campo que no está llega como None: «None» no es un método ni una ruta
            metodo = str(ev["metodo"] or "").upper()
            ruta = str(ev["ruta"] or "")
        except (KeyError, TypeError, ValueError):
            self.invalidos += 1
            return
        if n < 1 or not 100 <= estado <= 599 or not ruta or not metodo:
            self.invalidos += n if n > 0 else 1
            return
        self.validos += n
        accion = str(ev.get("accion_waf") or "")
        if accion and "".join(c for c in accion.lower() if c.isalnum()) in MITIGADAS:
            self.mitigadas += n
            return
        ruta = _camino(ruta)
        ja4 = str(ev.get("ja4") or "").lower()
        ja4 = ja4 if JA4.fullmatch(ja4) else ""
        try:
            asn = int(str(ev.get("asn") or 0).upper().removeprefix("AS"))
        except ValueError:
            asn = 0
        asn = asn if 0 < asn < 2**32 else 0
        ua = str(ev.get("ua") or "")
        if "%20" in ua and " " not in ua:  # Akamai y CloudFront lo entregan codificado
            ua = unquote(ua)
        grupo = self.norm.grupo_ruta(ruta)
        self.sin_ja4 += 0 if ja4 else n
        self.sin_asn += 0 if asn else n
        self.e5xx += n if estado >= 500 else 0
        conocido = 0
        for i, actor in enumerate(self.actores):
            if es_actor(actor, asn, ua):
                self.conocidos[i] = self.conocidos.get(i, 0) + n
                conocido = 1
                break
        clave = (ja4, asn, self.norm.grupo_ua(ua), metodo if metodo in METODOS else "", grupo)
        # El 429 lo pone nuestra propia defensa cuando alguien va rápido. Contarlo como error
        # convertía en ataque a cualquier rastreador al que ya se estaba frenando.
        cuentas = (
            n,
            n if 400 <= estado < 500 and estado != 429 else 0,
            n if estado == 404 and not grupo else 0,
            n if ESTATICO.search(ruta) else 0,
        )
        if self._sumas is not None:
            suma = self._sumas.setdefault(clave, [0, 0, 0, 0])
            for i, v in enumerate(cuentas):
                suma[i] += v
            return
        self.filas.append((*clave, *cuentas, 0, str(ev.get("ip") or ""), ruta, estado, conocido))

    def trafico(self) -> Trafico:
        if self._sumas is not None:
            return Trafico.de_filas([(*k, *v) for k, v in self._sumas.items()])
        return Trafico.de_filas(self.filas)
