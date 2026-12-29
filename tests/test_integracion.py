"""Contra un OpenSearch de verdad. Se ejecuta en la integración continua."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

import pytest

from centinela import motor
from centinela.config import interpreta
from centinela.servicio import Centinela
from centinela.simulador import RUTAS, SENSIBLES, ventana
from tests.conftest import FIN

URL = os.environ.get("OPENSEARCH_URL", "")
pytestmark = [pytest.mark.integracion, pytest.mark.skipif(not URL, reason="sin OPENSEARCH_URL")]


def _pide(ruta: str, cuerpo: bytes, tipo: str = "application/json", metodo: str = "POST") -> Any:
    r = urllib.request.Request(URL + ruta, cuerpo, {"Content-Type": tipo}, method=metodo)
    return json.load(urllib.request.urlopen(r, timeout=120))


def test_opensearch_de_verdad(tmp_path: Any, historico: Any) -> None:
    mapa = {"mappings": {"properties": {"@timestamp": {"type": "date", "format": "epoch_second"}}}}
    _pide("/waf-prueba", json.dumps(mapa).encode(), metodo="PUT")
    evs = ventana("escaner", 40)
    lineas = []
    # el evento de fuera de rango comprueba que el límite superior no se incluye
    for t, e in [*historico, *((FIN, e) for e in evs), (FIN + 600, evs[0])]:
        lineas += ['{"index":{}}', json.dumps({"@timestamp": t, **e})]
    for i in range(0, len(lineas), 40_000):
        r = _pide("/waf-prueba/_bulk", ("\n".join(lineas[i : i + 40_000]) + "\n").encode(), "application/x-ndjson")
        assert not r["errors"]
    _pide("/waf-prueba/_refresh", b"")
    cfg = interpreta({"base_datos": str(tmp_path / "c.db"), "servicios": {"tienda": {
        "waf": "cloudflare", "rutas": RUTAS, "rutas_sensibles": SENSIBLES,
        "fuente": {"tipo": "opensearch", "url": URL, "indice": "waf-prueba", "campo_tiempo": "@timestamp", "pagina": 1000,
                   "permitir_http": True}}}})  # fmt: skip
    c = Centinela(cfg, {})
    s = cfg.servicios["tienda"]
    assert c.lee_ventana(s, FIN).validos == len(evs)
    assert c.carga_historico(s, 7, FIN + 300) == 7 * 144
    assert c.bd.linea_base("tienda", FIN, 7).total == len(historico)
    assert c.procesa(s, FIN)[0] == motor.CON_REGLA
