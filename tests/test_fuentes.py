from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pytest

from centinela.errores import ConfigError, FuenteError, ServicioExternoError
from centinela.fuentes import crea_fuente, extrae, renombra
from centinela.http import Cliente, valida_url

SEC = {"S": "clave-secreta"}


def nd(*objs: Any) -> bytes:
    return b"\n".join(json.dumps(o).encode() for o in objs)


def test_extrae() -> None:
    r = {"a": {"b": [1, 2]}, "h": [{"name": "Host", "value": "x"}, {"name": "user-agent", "value": "curl/8"}], "p.q": 3}
    assert extrae(r, "a.b") == 1 and extrae(r, "h[name=User-Agent].value") == "curl/8"
    assert extrae(r, "p.q") == 3 and extrae(r, "a.x.y") is None and extrae(r, "h[name=No].value") is None
    assert renombra({"M": "GET"}, {"metodo": "M"}) == {"metodo": "GET"}


def test_fichero(tmp_path: Path) -> None:
    f = tmp_path / "x.jsonl.gz"
    with gzip.open(f, "wt") as g:
        g.write('{"t":"2027-01-01T00:00:00Z","x":1}\n\n{"t":1798761600500,"x":2}\n{"t":1798761660,"x":3}\n')
    lee = crea_fuente({"tipo": "fichero", "ruta": str(f), "campo_tiempo": "t"}, {}).lee
    assert [r["x"] for r in lee(1798761600, 1798761660)] == [1, 2]
    (tmp_path / "mal").write_text("{roto")
    with pytest.raises(FuenteError, match="línea 1"):
        list(crea_fuente({"tipo": "fichero", "ruta": str(tmp_path / "mal")}, {}).lee(0, 1))
    with pytest.raises(FuenteError):
        list(crea_fuente({"tipo": "fichero", "ruta": "/no/existe"}, {}).lee(0, 1))


def test_splunk(servidor: Any, caplog: Any) -> None:
    cfg = {"tipo": "splunk", "url": servidor.url, "secreto_env": "S", "consulta": "search index=waf"}
    servidor.responde = lambda _: (
        200,
        nd({"preview": True, "result": {"x": 0}}, {"preview": False, "result": {"x": 1}}),
    )
    assert list(crea_fuente(cfg, SEC).lee(10, 20)) == [{"x": 1}]
    p = servidor.peticiones[0]
    q = parse_qs(p["cuerpo"])
    assert p["ruta"] == "/services/search/v2/jobs/export" and p["cab"]["Authorization"] == "Bearer clave-secreta"
    assert (q["earliest_time"], q["latest_time"], q["output_mode"]) == (["10"], ["20"], ["json"])
    servidor.responde = lambda _: (200, nd({"messages": [{"type": "FATAL", "text": "sin permiso"}]}))
    with pytest.raises(FuenteError, match="error en la búsqueda"):  # el texto ajeno, solo al registro
        list(crea_fuente(cfg, SEC).lee(10, 20))
    assert "sin permiso" in caplog.text
    with pytest.raises(ConfigError):
        crea_fuente({**cfg, "consulta": "index=waf"}, SEC)
    with pytest.raises(ConfigError):
        crea_fuente(cfg, {})


def test_opensearch(servidor: Any) -> None:
    def r(p: dict[str, Any]) -> tuple[int, Any]:
        if p["metodo"] == "DELETE":
            return 200, {}
        x = [1, 2] if "scroll=2m" in p["ruta"] else []
        return 200, {"_scroll_id": "s", "timed_out": False, "_shards": {"failed": 0},
                     "hits": {"hits": [{"_source": {"x": i}} for i in x]}}  # fmt: skip

    servidor.responde = r
    cfg = {"tipo": "opensearch", "url": servidor.url, "indice": "waf-*", "secreto_env": "S", "usuario": "u",
           "filtro": {"term": {"host": "a"}}}  # fmt: skip
    assert [d["x"] for d in crea_fuente(cfg, SEC).lee(10, 20)] == [1, 2]
    filtro = servidor.peticiones[0]["json"]["query"]["bool"]["filter"]
    assert filtro[0]["range"]["@timestamp"] == {"gte": 10_000, "lt": 20_000, "format": "epoch_millis"}
    assert filtro[1] == cfg["filtro"] and servidor.peticiones[0]["cab"]["Authorization"].startswith("Basic ")
    assert servidor.peticiones[-1]["metodo"] == "DELETE"
    servidor.responde = lambda _: (200, {"_shards": {"failed": 1}, "hits": {"hits": []}})
    with pytest.raises(FuenteError, match="parciales"):
        list(crea_fuente(cfg, SEC).lee(10, 20))


@pytest.mark.parametrize("flujo", [False, True])
def test_xsiam(servidor: Any, flujo: bool) -> None:
    vueltas = iter(["PENDING", "SUCCESS"])

    def r(p: dict[str, Any]) -> tuple[int, Any]:
        if p["ruta"].endswith("start_xql_query"):
            return 200, {"reply": "q1"}
        if p["ruta"].endswith("stream"):
            return 200, nd({"x": 1}, {"x": 2})
        res = {"stream_id": "f"} if flujo else {"data": [{"x": 1}, {"x": 2}]}
        return 200, {"reply": {"status": next(vueltas), "number_of_results": 2, "results": res}}

    servidor.responde = r
    cfg = {"tipo": "xsiam", "url": servidor.url, "secreto_env": "S", "clave_id": 7, "consulta": "dataset = x",
           "tipo_clave": "avanzada", "pausa": 0}  # fmt: skip
    assert [d["x"] for d in crea_fuente(cfg, SEC).lee(10, 20)] == [1, 2]
    p = servidor.peticiones[0]
    cab = {k.lower(): v for k, v in p["cab"].items()}
    firma = hashlib.sha256(f"clave-secreta{cab['x-xdr-nonce']}{cab['x-xdr-timestamp']}".encode()).hexdigest()
    assert cab["authorization"] == firma and cab["x-xdr-auth-id"] == "7"
    assert p["json"]["request_data"]["timeframe"] == {"from": 10_000, "to": 19_999}


def test_xsiam_incompleto_falla(servidor: Any) -> None:
    cfg = {"tipo": "xsiam", "url": servidor.url, "secreto_env": "S", "clave_id": 7, "consulta": "x"}
    for cuerpo in (
        {"status": "PARTIAL_SUCCESS"},
        {"status": "SUCCESS", "number_of_results": 5, "results": {"data": [{}]}},
    ):
        servidor.responde = lambda p, c=cuerpo: (200, {"reply": "q" if "start" in p["ruta"] else c})
        with pytest.raises(FuenteError):
            list(crea_fuente(cfg, SEC).lee(10, 20))


def test_http(servidor: Any) -> None:
    codigos = iter([503, 200])
    servidor.responde = lambda _: (next(codigos), {"ok": 1})
    assert Cliente(servidor.url, pausa=0).json("GET", "/") == {"ok": 1}
    servidor.peticiones.clear()
    servidor.responde = lambda _: (302, {})
    with pytest.raises(ServicioExternoError, match="302"):  # no se lleva la credencial a otra parte
        Cliente(servidor.url, {"Authorization": "secreto"}, pausa=0).json("GET", "/")
    assert len(servidor.peticiones) == 1
    servidor.responde = lambda _: (401, {"eco": "secreto"})
    with pytest.raises(ServicioExternoError) as e:
        Cliente(servidor.url, {"Authorization": "secreto"}).json("GET", "/")
    assert "secreto" not in str(e.value)
    for mala in ("ftp://x", "http://siem.example", "https://u:p@x", "nada"):
        with pytest.raises(ConfigError):
            valida_url(mala)
    assert valida_url("http://siem.example/", permitir_http=True) == "http://siem.example"
