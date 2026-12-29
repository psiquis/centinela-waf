"""Una cuenta de Cloudflare de mentira, con las mismas rutas que la API real.

La usan «centinela panel --demo» y las pruebas: así se ejercita el mismo código que contra Cloudflare.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import numpy as np

from centinela.simulador import ATAQUES, legitimo

TOKEN = "demo"
DOMINIOS = {
    "a" * 32: ("tienda.example", "enterprise", "escaner"),
    "b" * 32: ("blog.example", "free", "robo_documentos"),
    "c" * 32: ("clientes.example", "business", "mimetico"),
}
PASO = 600


class CuentaDemo:
    def __init__(self, ahora: int | None = None, por_ventana: int = 260, pagina: int = 10_000):
        # el ataque cae en la última ventana cerrada cuando arranca
        self.ataque = ((ahora or int(time.time())) - 300) // PASO * PASO - PASO
        self.por_ventana, self.pagina = por_ventana, pagina
        self.reglas: dict[str, list[dict[str, Any]]] = {}
        self._cache: dict[tuple[str, int], list[dict[str, Any]]] = {}
        cuenta = self

        class H(BaseHTTPRequestHandler):
            def _responde(self) -> None:
                largo = int(self.headers.get("Content-Length") or 0)
                cuerpo = json.loads(self.rfile.read(largo)) if largo else {}
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    codigo, r = 403, {"success": False, "errors": [{"message": "token no válido"}]}
                else:
                    codigo, r = cuenta.atiende(self.command, self.path, cuerpo)
                datos = json.dumps(r).encode()
                self.send_response(codigo)
                self.send_header("Content-Length", str(len(datos)))
                self.end_headers()
                self.wfile.write(datos)

            do_GET = do_POST = do_DELETE = _responde

            def log_message(self, *a: Any) -> None: ...

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def cierra(self) -> None:
        self.http.shutdown()
        self.http.server_close()

    def eventos(self, zona: str, t: int) -> list[dict[str, Any]]:
        clave = (zona, t // PASO % 144)  # un día que se repite: basta para la demo
        if clave not in self._cache:
            n = int(self.por_ventana * (1 + 0.45 * math.sin((t % 86_400) / 86_400 * 2 * math.pi - 1.8)))
            self._cache[clave] = legitimo(np.random.default_rng(int(zona[0], 16) * 1_000 + clave[1]), n)
        if t == self.ataque:
            return self._cache[clave] + ATAQUES[DOMINIOS[zona][2]](np.random.default_rng(7))
        return self._cache[clave]

    def atiende(self, metodo: str, camino: str, cuerpo: dict[str, Any]) -> tuple[int, Any]:
        if camino.startswith("/zones?"):
            zonas = [{"id": i, "name": n, "plan": {"legacy_id": p}} for i, (n, p, _) in DOMINIOS.items()]
            return 200, {"result": zonas, "result_info": {"total_pages": 1}}
        if camino == "/graphql":
            return 200, self._graphql(cuerpo)
        m = re.fullmatch(r"/zones/(\w{32})/rulesets(/.*)?", camino)
        if not m or m[1] not in DOMINIOS:
            return 404, {}
        zona, resto = m[1], m[2] or ""
        if metodo == "GET" and resto.endswith("/entrypoint"):
            return (200, self._conjunto(zona)) if zona in self.reglas else (404, {})
        if metodo == "POST" and not resto:
            self.reglas[zona] = [{**r, "id": f"r{i}"} for i, r in enumerate(cuerpo["rules"])]
            return 200, self._conjunto(zona)
        if metodo == "POST":
            self.reglas[zona].append({**cuerpo, "id": f"r{time.monotonic_ns()}"})
            return 200, self._conjunto(zona)
        quedan = [r for r in self.reglas.get(zona, []) if r["id"] != resto.rsplit("/", 1)[-1]]
        if len(quedan) == len(self.reglas.get(zona, [])):
            return 404, {}
        self.reglas[zona] = quedan
        return 200, self._conjunto(zona)

    def _conjunto(self, zona: str) -> dict[str, Any]:
        return {"result": {"id": f"conjunto-{zona[0]}", "rules": self.reglas[zona]}}

    def _graphql(self, cuerpo: dict[str, Any]) -> dict[str, Any]:
        v, q = cuerpo["variables"], cuerpo["query"]
        if v["zona"] not in DOMINIOS:
            return {"data": {"viewer": {"zones": []}}, "errors": None}
        if "settings" in q:
            lim = {"enabled": True, "maxDuration": 86_400, "maxPageSize": self.pagina, "notOlderThan": 31 * 86_400}
            return _zonas({"settings": {"httpRequestsAdaptiveGroups": lim}})
        dims = q.split("dimensions {")[1].split("}")[0].split()
        if "ja4" in dims and DOMINIOS[v["zona"]][1] != "enterprise":
            return {"data": None, "errors": [{"message": "zone does not have access to the field ja4"}]}
        desde, hasta = (
            int(datetime.fromisoformat(v["filtro"][k]).timestamp()) for k in ("datetime_geq", "datetime_lt")
        )
        mapa = {"clientIP": "ip", "clientAsn": "asn", "ja4": "ja4", "userAgent": "ua",
                "clientRequestHTTPMethodName": "metodo", "clientRequestPath": "ruta",
                "edgeResponseStatus": "estado"}  # fmt: skip
        n: Counter[tuple[Any, ...]] = Counter()
        for t in range(desde // PASO * PASO, hasta, PASO):
            for i, e in enumerate(self.eventos(v["zona"], t)):
                minuto = t + i % 10 * 60
                if desde <= minuto < hasta:
                    cuando = datetime.fromtimestamp(minuto, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                    n[tuple(cuando if d == "datetimeMinute" else e[mapa[d]] for d in dims)] += 1
        grupos = [{"count": k, "dimensions": dict(zip(dims, g, strict=True))} for g, k in n.most_common(v["limite"])]
        return _zonas({"httpRequestsAdaptiveGroups": grupos})


def _zonas(z: dict[str, Any]) -> dict[str, Any]:
    return {"data": {"viewer": {"zones": [z]}}, "errors": None}
