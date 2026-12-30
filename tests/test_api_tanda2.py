"""Rutas nuevas de la API: qué hacen y quién puede. Y el reenvío de la auditoría."""

from __future__ import annotations

import csv
import io
import json
import socket
from pathlib import Path
from typing import Any

import pytest

from centinela.almacen import Almacen
from centinela.config import interpreta
from centinela.errores import CentinelaError
from centinela.modelo import Regla
from centinela.reenvio import Reenvio
from centinela.servicio import Centinela
from tests.conftest import Servidor
from tests.test_servidor import DATOS, Montaje, de, demo  # noqa: F401 - «demo» es un fixture

ACTORES, DESPLIEGUES = "/api/clientes/acme/servicios/tienda/actores", "/api/clientes/acme/servicios/tienda/despliegues"


def alerta(m: Montaje, servicio: str = "acme/tienda", regla: Any = None, **mas: Any) -> str:
    bd = m.bd()
    try:
        cliente = servicio.partition("/")[0]
        datos = {**DATOS, **mas.pop("datos", {})}
        r = Regla.de(regla) if regla else None
        return bd.crea_propuesta(servicio, 600, "alerta_sin_regla", "f", r, datos, cliente=cliente, **mas)
    finally:
        bd.cierra()


def test_actores_con_roles_y_clientes(demo: Montaje) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    for malo in ({"ua": "Chrome/", "nota": "x"}, {"nota": "x"}, {"asn": 1, "nota": "x", "caduca": "2000-01-01"}):
        assert ana.post(ACTORES, malo)[0] == 422, malo
    codigo, r = ana.post(ACTORES, {"asn": 64600, "nota": "integración del socio"})
    assert codigo == 200
    (a,) = ana.get(ACTORES)[1]["actores"]
    assert (a["asn"], a["nota"], a["persona"], a["id"]) == (64600, "integración del socio", "ana", r["id"])
    # lucía solo ve globex; lo de acme no existe para ella
    assert lucia.get(ACTORES)[0] == 404 and lucia.post(ACTORES, {"asn": 1, "nota": "x"})[0] == 404
    assert lucia.post(f"{ACTORES}/{r['id']}/baja")[0] == 404
    ajeno = "/api/clientes/globex/servicios/blog/actores"
    assert lucia.get(ajeno)[0] == 200 and lucia.post(ajeno, {"asn": 1, "nota": "x"})[0] == 403
    assert ana.get(ajeno)[0] == 404
    # un servicio de otro cliente no se alcanza por la dirección de este, ni su actor desde otro servicio
    assert ana.get("/api/clientes/acme/servicios/blog/actores")[0] == 404
    assert ana.post(f"/api/clientes/acme/servicios/clientes/actores/{r['id']}/baja")[0] == 404
    assert ana.post(f"{ACTORES}/{r['id']}/baja") == (200, {"ok": True})
    assert ana.get(ACTORES)[1]["actores"] == []
    acciones = [(x["accion"], x["objeto"]) for x in demo.nav("admin").get("/api/auditoria")[1]["administracion"]]
    assert ("alta", f"actor:acme/tienda/{r['id']}") in acciones
    assert ("baja", f"actor:acme/tienda/{r['id']}") in acciones


def test_conocido_desde_la_alerta(demo: Montaje) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    pid = alerta(demo)
    assert lucia.post(f"/api/propuesta/{pid}/conocido", {"asn": 1, "nota": "x"})[0] == 404
    assert ana.post(f"/api/propuesta/{pid}/conocido", {"nota": "sin nada"})[0] == 422
    assert ana.get(f"/api/propuesta/{pid}")[1]["estado"] == "pendiente"
    codigo, r = ana.post(f"/api/propuesta/{pid}/conocido", {"asn": 64601, "nota": "rastreador"})
    assert (codigo, r["estado"]) == (200, "legitimo")
    assert [a["id"] for a in ana.get(ACTORES)[1]["actores"]] == [r["id"]]
    # cerrada ya: no se crea otro actor
    assert ana.post(f"/api/propuesta/{pid}/conocido", {"asn": 2, "nota": "x"})[0] == 422
    assert len(ana.get(ACTORES)[1]["actores"]) == 1
    ana.post(f"{ACTORES}/{r['id']}/baja")


def test_despliegues(demo: Montaje) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    assert ana.post(DESPLIEGUES, {"horas": 500, "motivo": "v2"})[0] == 422
    assert ana.post(DESPLIEGUES, {"horas": 2, "motivo": " "})[0] == 422
    assert ana.post(DESPLIEGUES, {"horas": 2, "motivo": "v2"})[0] == 200
    (d,) = ana.get(DESPLIEGUES)[1]["despliegues"]
    assert d["motivo"] == "v2" and d["persona"] == "ana"
    assert lucia.get(DESPLIEGUES)[0] == 404 and lucia.post(f"{DESPLIEGUES}/{d['id']}/fin")[0] == 404
    assert ana.post(f"/api/clientes/acme/servicios/clientes/despliegues/{d['id']}/fin")[0] == 404
    assert ana.post(f"{DESPLIEGUES}/abc/fin")[0] == 404
    assert ana.post(f"{DESPLIEGUES}/{d['id']}/fin") == (200, {"ok": True})
    assert ana.get(DESPLIEGUES)[1]["despliegues"] == []
    ajeno = "/api/clientes/globex/servicios/blog/despliegues"
    assert lucia.post(ajeno, {"horas": 1, "motivo": "x"})[0] == 403


def test_estados_de_cierre_y_marcado_a_mano(demo: Montaje) -> None:  # noqa: F811
    admin, lucia = demo.nav("admin"), demo.nav("lucia")
    pid = alerta(demo, "globex/blog", {"asn": 64500})
    url = f"/api/propuesta/{pid}/decide"
    assert lucia.post(url, {"accion": "legitimo", "motivo": "x"})[0] == 403
    assert admin.post(url, {"accion": "legitimo"})[0] == 422
    assert admin.post(url, {"accion": "marcar_aplicada"})[0] == 422  # sin aprobar
    assert admin.post(url, {"accion": "aprobar"})[0] == 200
    detalle = admin.get(f"/api/propuesta/{pid}")[1]
    assert detalle["puede_marcar_aplicada"] and not detalle["puede_marcar_retirada"]
    assert admin.post(url, {"accion": "marcar_aplicada"})[1]["aplicada"] is True
    detalle = admin.get(f"/api/propuesta/{pid}")[1]
    assert detalle["manual"] and detalle["aplicada"] and detalle["puede_marcar_retirada"]
    assert admin.post(url, {"accion": "confirmada_fuera", "motivo": "ya en el WAF"})[0] == 200
    detalle = admin.get(f"/api/propuesta/{pid}")[1]
    assert detalle["retirada_pendiente"] and "márcala como retirada" in detalle["retirada_error"]
    assert admin.post(url, {"accion": "marcar_retirada"})[0] == 200
    detalle = admin.get(f"/api/propuesta/{pid}")[1]
    assert not detalle["aplicada"] and not detalle["retirada_pendiente"]
    assert detalle["estado"] == "confirmada_fuera"


def test_cola_filtros_campana_y_pendientes(demo: Montaje) -> None:  # noqa: F811
    admin, ana = demo.nav("admin"), demo.nav("ana")
    mia = alerta(demo, "acme/tienda", campana="j|1", prioridad=3)
    alerta(demo, "globex/blog", campana="j|1", prioridad=3)
    admin.post(f"/api/propuesta/{mia}/asigna", {"usuario": "ana"})
    codigo, r = ana.get("/api/cola?asignada=mias&orden=recientes")
    assert (
        codigo == 200
        and mia in [p["id"] for p in r["propuestas"]]
        and all(p["asignada"] == "ana" for p in r["propuestas"])
    )
    assert all(p["asignada"] is None for p in ana.get("/api/cola?asignada=nadie")[1]["propuestas"])
    antiguas = admin.get("/api/cola?orden=antiguedad")[1]["propuestas"]
    assert [p["ventana"] for p in antiguas] == sorted(p["ventana"] for p in antiguas)
    assert ana.get("/api/cola?orden=azar")[0] == 400 and ana.get("/api/cola?asignada=otro")[0] == 400
    # «también en N» solo cuenta lo que cada uno puede ver
    assert next(p for p in admin.get("/api/cola")[1]["propuestas"] if p["id"] == mia)["tambien_en"] == 1
    assert ana.get(f"/api/propuesta/{mia}")[1]["tambien_en"] == 0
    r = ana.get("/api/cola?estado=legitimo")[1]
    assert r["pendientes"] == ana.get("/api/cola?estado=pendiente")[1]["total"]


def test_consulta_siem_y_descarga(demo: Montaje) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    pid = alerta(demo, regla={"asn": 64500})
    assert ana.get(f"/api/propuesta/{pid}")[1]["consulta_siem"] == ""  # las analíticas no tienen consulta
    assert ana.post(f"/api/propuesta/{pid}/descarga", {"forma": "copia"}) == (200, {"ok": True})
    assert ana.post(f"/api/propuesta/{pid}/descarga", {"forma": "otra"})[0] == 422
    assert lucia.post(f"/api/propuesta/{pid}/descarga", {"forma": "copia"})[0] == 404
    acciones = demo.nav("admin").get("/api/auditoria")[1]["administracion"]
    assert any(x["accion"] == "descarga" and x["objeto"] == f"regla:acme/tienda/{pid}" for x in acciones)
    assert any(x["accion"] == "entrar" and x["usuario"] == "ana" for x in acciones)


def test_metricas_e_informe_por_cliente(demo: Montaje) -> None:  # noqa: F811
    admin, ana, lucia = demo.nav("admin"), demo.nav("ana"), demo.nav("lucia")
    pid = alerta(demo, regla={"asn": 64500})
    ana.post(f"/api/propuesta/{pid}/decide", {"accion": "legitimo", "motivo": "=HYPERLINK(1)"})
    r = ana.get("/api/metricas")[1]
    assert [c["cliente"] for c in r["clientes"]] == ["acme"]
    assert r["total"]["estados"]["legitimo"] >= 1 and r["total"]["decididas"] >= 1
    assert r["total"]["mediana_segundos"] is not None and r["total"]["p90_segundos"] >= 0
    assert {c["cliente"] for c in admin.get("/api/metricas")[1]["clientes"]} == {"acme", "globex"}
    assert ana.get("/api/metricas?cliente=globex")[0] == 404 and lucia.get("/api/informe?cliente=acme")[0] == 404
    codigo, cab, texto = ana.crudo("GET", "/api/informe")
    assert codigo == 200 and cab["Content-Type"].startswith("text/csv") and "attachment" in cab["Content-Disposition"]
    filas = list(csv.DictReader(io.StringIO(texto)))
    assert {f["cliente"] for f in filas} == {"acme"}
    fila = next(f for f in filas if f["id"] == pid)
    assert fila["estado"] == "legitimo" and fila["quien"] == "ana" and fila["motivo"] == "'=HYPERLINK(1)"
    assert demo.nav().crudo("GET", "/api/informe")[0] == 401


def test_plantillas_y_consulta(demo: Montaje) -> None:  # noqa: F811
    ana = demo.nav("ana")
    r = ana.get("/api/plantillas")[1]
    assert {p["id"] for p in r["plantillas"]} >= {"cloudflare", "akamai", "aws_alb", "cloudfront", "azure_fd", "f5_xc"}
    assert r["por_waf"]["azure_fd"] == "azure_fd"
    codigo, f = ana.get("/api/consulta?tipo=splunk&plantilla=cloudflare&indice=waf&dominio=a.example")
    assert codigo == 200 and f["consulta"].startswith("search index=waf")
    assert ana.get("/api/consulta?tipo=splunk&indice=a%22b&dominio=a.example")[0] == 422


def test_salud_del_origen(demo: Montaje) -> None:  # noqa: F811
    servicios = demo.nav("admin").get("/api/clientes")[1]["clientes"][0]["servicios"]
    assert all(s["aviso_origen"] == "" for s in servicios)


# --- reenvío de la auditoría ------------------------------------------------------


def _cfg(tmp_path: Path, **auditoria: Any) -> Any:
    web = {"waf": "cloudflare", "fuente": {"tipo": "fichero", "ruta": "x"}}
    return interpreta({"base_datos": str(tmp_path / "a.db"), "servicios": {"web": web}, "auditoria": auditoria})


def test_reenvio_por_webhook_sigue_donde_se_quedo(tmp_path: Path, servidor: Servidor) -> None:
    cfg = _cfg(tmp_path, webhook_env="SIEM_URL", firma_env="SIEM_FIRMA", permitir_http=True)
    c = Centinela(cfg, {"SIEM_URL": f"{servidor.url}/eventos", "SIEM_FIRMA": "clave"})
    c.bd.audita_admin("ana", "alta", "cliente:acme", "nombre=ACME")
    servidor.responde = lambda _: (500, {})
    with pytest.raises(CentinelaError):
        c.reenvia_auditoria()
    servidor.responde = lambda _: (200, {})
    servidor.peticiones.clear()
    c.reenvia_auditoria()
    (p,) = servidor.peticiones
    assert p["json"]["eventos"][0]["objeto"] == "cliente:acme" and p["cab"]["X-Centinela-Firma"].startswith("sha256=")
    servidor.peticiones.clear()
    c.reenvia_auditoria()
    assert not servidor.peticiones
    c.bd.cierra()


@pytest.mark.parametrize("esquema", ["udp", "tcp"])
def test_reenvio_por_syslog(tmp_path: Path, esquema: str) -> None:
    udp = esquema == "udp"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        if not udp:
            s.listen()
        bd = Almacen(tmp_path / "a.db")
        bd.audita_admin("ana", "alta", "cliente:acme", "con\nsalto")
        r = Reenvio({"syslog": f"{esquema}://127.0.0.1:{s.getsockname()[1]}"}, {})
        assert r.envia(bd) == 1
        if udp:
            datos = s.recv(10_000)
        else:
            conexion, _ = s.accept()
            with conexion:
                datos = conexion.recv(10_000)
            largo, _, datos = datos.partition(b" ")
            assert int(largo) == len(datos)
        assert datos.startswith(b"<110>1 ") and b"\n" not in datos
        assert json.loads(datos[datos.index(b"{") :])["usuario"] == "ana"
        bd.cierra()
