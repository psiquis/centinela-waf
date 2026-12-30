"""Todo lo que se habla con Cloudflare: dominios, tráfico y reglas.

Es el único WAF al que Centinela se conecta. Leer pide un token de solo lectura. Escribir es
opcional, hay que activarlo en la configuración y siempre lo inicia una persona.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar

from centinela.cerrojos import Cerrojos
from centinela.errores import FuenteError, ServicioExternoError
from centinela.http import Cliente, Red

log = logging.getLogger("centinela")

API = "https://api.cloudflare.com/client/v4"
FASE = "http_request_firewall_custom"
ZONA = re.compile(r"[0-9a-f]{32}")
PERMISOS_LECTURA = ("Zone > Zone > Read", "Zone > Analytics > Read")
PERMISO_ESCRITURA = "Zone > Zone WAF > Edit"
_ZONAS = Cerrojos()  # dos reglas a la vez en una zona sin reglas crearían dos conjuntos


@dataclass(frozen=True)
class Zona:
    id: str
    nombre: str
    plan: str

    @property
    def enterprise(self) -> bool:
        return self.plan == "enterprise"


class Cloudflare:
    def __init__(
        self, token: str, url: str = API, *, permitir_http: bool = False, pausa: float = 1.1, red: Red | None = None
    ):
        cab = {"Authorization": f"Bearer {token}"}
        comun: dict[str, Any] = {"permitir_http": permitir_http, "red": red, "nombre": "Cloudflare"}
        lectura = (
            f"Revisa que sea válido y tenga permisos {' y '.join(p.split(' > ', 1)[1] for p in PERMISOS_LECTURA)}."
        )
        self.http = Cliente(url, cab, rechazo=lectura.replace(" > ", " "), **comun)
        # crear una regla no se reintenta a ciegas: podría quedar repetida
        escritura = f"Revisa que sea válido y tenga el permiso {PERMISO_ESCRITURA.replace(' > ', ' ')}."
        self.escribe = Cliente(url, cab, intentos=1, rechazo=escritura, **comun)
        self.pausa, self._ultima = pausa, 0.0

    # --- dominios ------------------------------------------------------------------

    def zonas(self) -> list[Zona]:
        fuera, pagina = [], 1
        while True:
            r = self.http.json("GET", f"/zones?status=active&per_page=50&page={pagina}")
            for z in r["result"]:
                plan = str((z.get("plan") or {}).get("legacy_id") or "free")
                fuera.append(Zona(z["id"], z["name"], plan))
            if pagina >= int((r.get("result_info") or {}).get("total_pages") or 1):
                return sorted(fuera, key=lambda z: z.nombre)
            pagina += 1

    # --- tráfico -------------------------------------------------------------------

    def graphql(self, consulta: str, variables: Mapping[str, Any]) -> dict[str, Any]:
        # el límite por defecto es de 300 consultas cada cinco minutos
        espera = self.pausa - (time.monotonic() - self._ultima)
        if espera > 0:
            time.sleep(espera)
        self._ultima = time.monotonic()
        r = self.http.json("POST", "/graphql", {"query": consulta, "variables": variables})
        if r.get("errors"):
            log.error("Cloudflare Analytics: %s", " ".join(str(r["errors"][0].get("message")).split())[:300])
            if "ja4" in str(r["errors"][0].get("message")):
                claro = "El plan de ese dominio no da acceso a JA4 en las analíticas."
                raise FuenteError("Cloudflare Analytics no da acceso a ja4 en ese dominio", claro=claro)
            claro = "Cloudflare no ha aceptado la consulta de analíticas. El detalle está en el registro del servidor."
            raise FuenteError("Cloudflare Analytics ha devuelto un error", claro=claro)
        zonas = r["data"]["viewer"]["zones"]
        if not zonas:
            raise FuenteError("el token no puede leer las analíticas de ese dominio")
        return dict(zonas[0])

    # --- reglas --------------------------------------------------------------------

    def _conjunto(self, zona: str) -> dict[str, Any] | None:
        try:
            r = self.http.json("GET", f"/zones/{zona}/rulesets/phases/{FASE}/entrypoint")
        except ServicioExternoError as e:
            if e.codigo == 404:
                return None
            raise
        return dict(r["result"])

    def reglas(self, zona: str) -> list[dict[str, str]]:
        """Las reglas personalizadas de la zona, con lo necesario para reconocer y retirar las propias."""
        actual = self._conjunto(zona)
        if actual is None:
            return []
        return [
            {"ref": str(x.get("ref") or ""), "descripcion": str(x.get("description") or ""), "zona": zona,
             "conjunto": str(actual["id"]), "regla": str(x["id"])}
            for x in actual.get("rules") or []
        ]  # fmt: skip

    def aplica(self, zona: str, ref: str, expresion: str, accion: str, descripcion: str) -> dict[str, str]:
        """Añade la regla al final de las reglas personalizadas. Si ya estaba, no la repite."""
        with _ZONAS.de(zona):
            return self._aplica(zona, ref, expresion, accion, descripcion)

    def _aplica(self, zona: str, ref: str, expresion: str, accion: str, descripcion: str) -> dict[str, str]:
        regla = {"ref": ref, "description": descripcion, "expression": expresion, "action": accion, "enabled": True}
        actual = self._conjunto(zona)
        if actual is None:
            cuerpo = {"name": "default", "kind": "zone", "phase": FASE, "rules": [regla]}
            actual = self.escribe.json("POST", f"/zones/{zona}/rulesets", cuerpo)["result"]
        elif not any(x.get("ref") == ref for x in actual.get("rules") or []):
            actual = self.escribe.json("POST", f"/zones/{zona}/rulesets/{actual['id']}/rules", regla)["result"]
        for x in actual.get("rules") or []:
            if x.get("ref") == ref:
                return {"zona": zona, "conjunto": str(actual["id"]), "regla": str(x["id"])}
        raise ServicioExternoError("Cloudflare no confirma que la regla se haya creado")

    def retira(self, donde: Mapping[str, str]) -> None:
        try:
            self.escribe.json("DELETE", f"/zones/{donde['zona']}/rulesets/{donde['conjunto']}/rules/{donde['regla']}")
        except ServicioExternoError as e:
            if e.codigo != 404:  # si alguien la ha borrado a mano, ya está hecho
                raise


_CONSULTA = """query ($zona: string, $filtro: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject, $limite: uint64!) {
  viewer { zones(filter: {zoneTag: $zona}) {
    httpRequestsAdaptiveGroups(filter: $filtro, limit: $limite) { count dimensions { %s } } } } }"""
_LIMITES = """query ($zona: string) { viewer { zones(filter: {zoneTag: $zona}) { settings {
  httpRequestsAdaptiveGroups { enabled maxDuration maxPageSize notOlderThan } } } } }"""


class Analiticas:
    """Tráfico de un dominio desde la API de analíticas, sin pasar por un SIEM.

    Cloudflare muestrea estos datos, así que las cuentas son estimaciones. Sirve para una prueba
    de concepto. Para decidir en serio, usa los logs completos.
    """

    CAMPOS: ClassVar[dict[str, str]] = {
        "ip": "clientIP", "asn": "clientAsn", "ja4": "ja4", "ua": "userAgent",
        "metodo": "clientRequestHTTPMethodName", "ruta": "clientRequestPath", "estado": "edgeResponseStatus",
        "n": "n",
    }  # fmt: skip

    def __init__(self, api: Cloudflare, zona: str, con_ja4: bool):
        self.api, self.zona = api, zona
        self.dims = [v for k, v in self.CAMPOS.items() if k != "n" and (k != "ja4" or con_ja4)]
        self._limites: dict[str, int] | None = None

    def _lim(self) -> dict[str, int]:
        if self._limites is None:
            s = self.api.graphql(_LIMITES, {"zona": self.zona})["settings"]["httpRequestsAdaptiveGroups"]
            if not s.get("enabled"):
                raise FuenteError("ese dominio no tiene analíticas HTTP disponibles")
            self._limites = {k: int(s[k]) for k in ("maxDuration", "maxPageSize", "notOlderThan")}
        return self._limites

    def _tramo(self, desde: int, hasta: int, dims: list[str]) -> Iterator[dict[str, Any]]:
        def iso(t: int) -> str:
            return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        lim = self._lim()
        if hasta - desde > lim["maxDuration"]:
            yield from self._parte(desde, hasta, dims)
            return
        filtro = {"datetime_geq": iso(desde), "datetime_lt": iso(hasta), "requestSource": "eyeball"}
        variables = {"zona": self.zona, "filtro": filtro, "limite": lim["maxPageSize"]}
        filas = self.api.graphql(_CONSULTA % " ".join(dims), variables)["httpRequestsAdaptiveGroups"]
        if len(filas) < lim["maxPageSize"]:
            yield from ({**f["dimensions"], "n": f["count"]} for f in filas)
        elif hasta - desde <= 60:
            raise FuenteError("más tráfico por minuto del que devuelven las analíticas: usa los logs del SIEM")
        else:  # página llena: puede faltar algo, se parte por la mitad
            yield from self._parte(desde, hasta, dims)

    def _parte(self, desde: int, hasta: int, dims: list[str]) -> Iterator[dict[str, Any]]:
        medio = desde + max(60, (hasta - desde) // 2 // 60 * 60)
        yield from self._tramo(desde, medio, dims)
        yield from self._tramo(medio, hasta, dims)

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        try:
            yield from self._tramo(desde, hasta, self.dims)
        except (KeyError, TypeError) as e:
            raise FuenteError("respuesta inesperada de Cloudflare Analytics") from e

    por_rangos: bool = True

    def lee_rango(self, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        """Un rango largo de una vez, con el minuto de cada grupo. Sin la IP, que no se guarda."""
        dims = [d for d in self.dims if d != "clientIP"] + ["datetimeMinute"]
        try:
            for f in self._tramo(desde, hasta, dims):
                yield int(datetime.fromisoformat(f.pop("datetimeMinute")).timestamp()), f
        except (KeyError, TypeError, ValueError) as e:
            raise FuenteError("respuesta inesperada de Cloudflare Analytics") from e

    def dias_disponibles(self) -> int:
        return self._lim()["notOlderThan"] // 86_400
