from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from centinela.acceso import Acceso
from centinela.almacen import APROBADA, ESQUEMA, PENDIENTE, Almacen
from centinela.cli import _carga_de_golpe, main
from centinela.config import Config, interpreta, lee_secretos
from centinela.cuenta_demo import CuentaDemo
from centinela.errores import CentinelaError, ConfigError, NoExisteError, PermisoError
from centinela.inventario import Inventario, config_soc, escribe_secreto, nombre_secreto
from centinela.modelo import Regla
from centinela.servicio import Centinela, prioridad
from centinela.simulador import RUTAS, SENSIBLES, ventana
from tests.conftest import FIN

CLAVE = "una clave bien larga"

# el esquema 2 tal y como se publicó, para migrar desde una base de verdad
ESQUEMA_2 = """
CREATE TABLE ventanas (servicio TEXT NOT NULL, inicio INTEGER NOT NULL, total INTEGER NOT NULL,
  decision TEXT NOT NULL, PRIMARY KEY (servicio, inicio)) WITHOUT ROWID;
CREATE TABLE trafico (servicio TEXT NOT NULL, inicio INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, metodo TEXT NOT NULL, ruta TEXT NOT NULL, n INTEGER NOT NULL, e4xx INTEGER NOT NULL,
  sondeo INTEGER NOT NULL, estaticos INTEGER NOT NULL,
  PRIMARY KEY (servicio, inicio, ja4, asn, ua, metodo, ruta)) WITHOUT ROWID;
CREATE TABLE propuestas (id TEXT PRIMARY KEY, servicio TEXT NOT NULL, ventana INTEGER NOT NULL,
  creada INTEGER NOT NULL, ultima INTEGER NOT NULL, veces INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL,
  firma TEXT NOT NULL, regla TEXT, datos TEXT NOT NULL, estado TEXT NOT NULL, caduca INTEGER,
  avisada INTEGER NOT NULL DEFAULT 0, aplicada TEXT);
CREATE INDEX propuestas_estado ON propuestas (servicio, estado);
CREATE TABLE auditoria (id INTEGER PRIMARY KEY AUTOINCREMENT, propuesta TEXT NOT NULL, fecha INTEGER NOT NULL,
  persona TEXT NOT NULL, accion TEXT NOT NULL, motivo TEXT NOT NULL);
CREATE TABLE despliegues (servicio TEXT NOT NULL, desde INTEGER NOT NULL, hasta INTEGER NOT NULL,
  persona TEXT NOT NULL, motivo TEXT NOT NULL);
"""


@pytest.mark.parametrize("version", [1, 2])
def test_migra_sin_perder_nada(tmp_path: Path, version: int) -> None:
    ruta = tmp_path / "v.db"
    bd = sqlite3.connect(ruta)
    bd.executescript(ESQUEMA_2)
    if version == 1:
        bd.execute("ALTER TABLE propuestas DROP COLUMN aplicada")
    columnas = "id,servicio,ventana,creada,ultima,veces,decision,firma,regla,datos,estado,caduca"
    for fila in (("p1", "tienda", 600, 700, 800, 3, "con_regla", "f", '{"asn": 64500}', '{"a": 1}', PENDIENTE, None),
                 ("p2", "blog", 600, 701, 600, 1, "sin_regla", "g", None, "{}", APROBADA, 999)):  # fmt: skip
        bd.execute(f"INSERT INTO propuestas ({columnas}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", fila)  # noqa: S608
    bd.execute("INSERT INTO auditoria (propuesta,fecha,persona,accion,motivo) VALUES ('p2',1,'ana','aprobada','ok')")
    bd.execute("INSERT INTO ventanas VALUES ('tienda', 600, 5, 'x')")
    bd.execute("INSERT INTO trafico VALUES ('tienda',600,'j',1,'u','GET','/',5,0,0,0)")
    bd.execute("INSERT INTO despliegues VALUES ('tienda',1,2,'ana','v')")
    bd.execute(f"PRAGMA user_version={version}")
    bd.commit()
    bd.close()

    for _ in range(2):  # reabrir una ya migrada no cambia nada
        a = Almacen(ruta)
        assert a.bd.execute("PRAGMA user_version").fetchone()[0] == ESQUEMA
        p1, p2 = a.propuesta("p1"), a.propuesta("p2")
        assert (p1["cliente"], p1["prioridad"], p1["asignada"], p1["veces"]) == ("local", 2, None, 3)
        assert p1["regla"] == Regla.de({"asn": 64500}) and p1["datos"] == {"a": 1}
        assert p2["estado"] == APROBADA and p2["caduca"] == 999
        assert [x["persona"] for x in a.auditoria("p2")] == ["ana"]
        assert a.ultima_ventana("tienda") == 600 and a.en_despliegue("tienda", 0, 5)
        assert a.bd.execute("SELECT sum(n) FROM trafico").fetchone()[0] == 5
        assert Inventario(a).clientes() == [] and Acceso(a).usuarios() == []
        a.cierra()


def test_aislamiento_en_el_almacen(tmp_path: Path) -> None:
    a = Almacen(tmp_path / "c.db")
    de_a = a.crea_propuesta("a/web", 600, "x", "f", None, {}, cliente="a")
    de_b = a.crea_propuesta("b/web", 600, "x", "f", None, {}, cliente="b", prioridad=1)
    a.anota(de_a, "ana", "aprobada", "")
    a.anota(de_b, "bea", "aprobada", "")
    assert [p["id"] for p in a.propuestas(clientes=["a"])] == [de_a]
    assert a.propuestas("b/web", clientes=["a"]) == [] and a.propuestas(estado=PENDIENTE, clientes=[]) == []
    assert len(a.propuestas()) == 2 and len(a.propuestas(clientes=("a", "b"))) == 2
    assert [x["cliente"] for x in a.historial(["a"])] == ["a"] and a.historial([]) == []
    assert len(a.historial()) == 2 and a.historial(desde=int(time.time()) + 10) == []
    with pytest.raises(NoExisteError) as ajena:
        a.propuesta(de_b, ["a"])
    with pytest.raises(NoExisteError) as nada:
        a.propuesta("nada", ["a"])
    assert str(ajena.value).replace(de_b, "X") == str(nada.value).replace("nada", "X")
    for clientes in (["a' OR '1'='1"], []):
        with pytest.raises(NoExisteError):
            a.propuesta(de_b, clientes)


@pytest.fixture
def inv(tmp_path: Path) -> Inventario:
    return Inventario(Almacen(tmp_path / "s.db"))


def fichero(inv: Inventario, cliente: str, ruta: Path, sid: str = "web", **mas: Any) -> None:
    inv.alta_conexion(cliente, "logs", "fichero", {"ruta": str(ruta)})
    inv.alta_servicio(cliente, sid, {
        "conexion": "logs", "waf": "aws", "retraso_minutos": 0, "rutas": RUTAS, "rutas_sensibles": SENSIBLES, **mas,
    })  # fmt: skip


def base(tmp_path: Path, **mas: Any) -> Config:
    red = {"permitidos": ["127.0.0.1"]}  # los servidores de prueba son locales
    return interpreta({"modo": "soc", "base_datos": str(tmp_path / "s.db"), "red": red, **mas})


def test_modo_en_la_configuracion() -> None:
    assert interpreta({"modo": "soc"}).soc
    with pytest.raises(ConfigError, match="al menos un servicio"):
        interpreta({})
    with pytest.raises(ConfigError, match="base de datos"):
        interpreta({"modo": "soc", "servicios": {"x": {}}})
    with pytest.raises(ConfigError, match="modo"):
        interpreta({"modo": "otro"})


def test_altas_no_validas(inv: Inventario, tmp_path: Path) -> None:
    for malo in ("local", "A", "a/b", "-a", "a" * 41, ""):
        with pytest.raises(ConfigError):
            inv.alta_cliente(malo, "x")
    with pytest.raises(ConfigError, match="nombre"):
        inv.alta_cliente("acme", " ")
    inv.alta_cliente("acme", "ACME")
    with pytest.raises(CentinelaError, match="ya existe"):
        inv.alta_cliente("acme", "otra")
    with pytest.raises(NoExisteError):
        inv.alta_conexion("nadie", "logs", "fichero", {"ruta": "x"})
    for tipo, datos, texto in (
        ("ftp", {}, "tipo"), ("splunk", {}, "url"), ("splunk", {"url": "http://siem.example.com"}, "https"),
        ("splunk", {"url": "https://u:p@siem.example.com"}, "credenciales"), ("splunk", {"url": "https://[x"}, "url"),
        ("splunk", {"url": "https://s.example", "secreto_env": "ANTHROPIC_API_KEY"}, "desconocidas"),
        ("fichero", {}, "ruta"),
    ):  # fmt: skip
        with pytest.raises(ConfigError, match=texto):
            inv.alta_conexion("acme", "c", tipo, datos)
    assert inv.conexiones("acme") == []


def test_un_servicio_guardado_siempre_arranca(inv: Inventario, tmp_path: Path) -> None:
    inv.alta_cliente("acme", "ACME")
    inv.alta_conexion("acme", "splunk", "splunk", {"url": "https://siem.example.com"})
    bien = {"conexion": "splunk", "waf": "akamai", "fuente": {"consulta": "search index=waf"}}
    for cambio, texto in (
        ({"waf": "otro"}, "waf"), ({"inventada": 1}, "desconocidas"), ({"conexion": None}, "falta conexion"),
        ({"conexion": "nada"}, "no existe"), ({"fuente": {}}, "consulta"), ({"fuente": {"consulta": "x"}}, "search"),
        ({"fuente": {"consulta": "search a", "url": "https://mal.example"}}, "desconocidas"),
        ({"fuente": {"consulta": "search a", "secreto_env": "OTRA"}}, "desconocidas"),
        ({"conexion_waf": "splunk"}, "Cloudflare"), ({"excepciones": 5}, "no válidos"),
    ):  # fmt: skip
        with pytest.raises((ConfigError, NoExisteError), match=texto):
            inv.alta_servicio("acme", "web", {**bien, **cambio})
    assert inv.servicios("acme") == []
    s = inv.alta_servicio("acme", "web", bien)
    assert (s.nombre, s.cliente, s.fuente["secreto_env"]) == ("acme/web", "acme", "CENT_ACME_SPLUNK")
    with pytest.raises(CentinelaError, match="ya existe"):
        inv.alta_servicio("acme", "web", bien)


def test_cambios_y_bajas_logicas(inv: Inventario, tmp_path: Path) -> None:
    inv.alta_cliente("acme", "ACME", contacto="soc@acme.example")
    fichero(inv, "acme", tmp_path / "t.jsonl")
    cfg = base(tmp_path)
    assert list(config_soc(cfg, inv.bd).servicios) == ["acme/web"]

    with pytest.raises(ConfigError, match="baja"):
        inv.baja_conexion("acme", "logs")  # la usa un servicio activo
    assert inv.conexion("acme", "logs")["activo"]
    with pytest.raises(ConfigError):
        inv.cambia_servicio("acme", "web", {"ventana_minutos": 7})
    inv.cambia_servicio("acme", "web", {"ventana_minutos": 15, "rutas": None})
    assert config_soc(cfg, inv.bd).servicios["acme/web"].ventana_minutos == 15
    assert "rutas" not in inv.servicio("acme", "web")["config"]

    inv.baja_cliente("acme")
    assert config_soc(cfg, inv.bd).servicios == {}
    assert inv.cliente("acme")["contacto"] == "soc@acme.example" and inv.servicios("acme")
    inv.cambia_cliente("acme", activo=True, usar_llm=False, nombre="ACME S.A.")
    assert not config_soc(cfg, inv.bd).servicios["acme/web"].usar_llm

    inv.baja_servicio("acme", "web")
    assert config_soc(cfg, inv.bd).servicios == {}
    inv.baja_conexion("acme", "logs")
    with pytest.raises(ConfigError, match="baja"):
        inv.cambia_servicio("acme", "web", activo=True)
    inv.cambia_conexion("acme", "logs", {"ruta": "/otra"}, activo=True)
    inv.cambia_servicio("acme", "web", activo=True)
    assert config_soc(cfg, inv.bd).servicios["acme/web"].fuente["ruta"] == "/otra"


def test_un_servicio_roto_se_aparta(inv: Inventario, tmp_path: Path) -> None:
    for c in ("acme", "globex"):
        inv.alta_cliente(c, c)
        fichero(inv, c, tmp_path / "t.jsonl")
    inv.bd.bd.execute("UPDATE servicios SET config=? WHERE cliente=?", ('{"conexion": "logs"}', "acme"))
    cfg = config_soc(base(tmp_path), inv.bd)
    assert list(cfg.servicios) == ["globex/web"] and "WAF" in cfg.errores["acme/web"]


def test_secretos_nombres_y_colisiones(inv: Inventario, tmp_path: Path) -> None:
    assert nombre_secreto("mi-banco", "splunk-pro") == "CENT_MI_BANCO_SPLUNK_PRO"
    inv.alta_cliente("a-b", "uno")
    inv.alta_cliente("a", "dos")
    assert inv.alta_conexion("a-b", "c", "cloudflare", {}) == "CENT_A_B_C"
    with pytest.raises(ConfigError, match="ya se usa"):  # daría el mismo nombre y leería el secreto del otro
        inv.alta_conexion("a", "b-c", "cloudflare", {})
    with pytest.raises(ConfigError, match="ya se usa"):
        inv.cambia_cliente("a", avisos=[{"tipo": "slack", "url_env": "CENT_A_B_C"}])
    inv.cambia_cliente("a", avisos=[{"tipo": "slack", "url_env": "CENT_A_X"}])
    with pytest.raises(ConfigError, match="ya se usa"):
        inv.alta_conexion("a", "x", "cloudflare", {})
    for avisos, texto in (
        ([{"tipo": "slack", "url_env": "ANTHROPIC_API_KEY"}], "empezar por"), ([{"tipo": "slack"}], "url_env"),
        ([{"tipo": "sms"}], "tipo"), ("slack", "lista"), ([{"tipo": "consola", "url": "x"}], "desconocidas"),
    ):  # fmt: skip
        with pytest.raises(ConfigError, match=texto):
            inv.cambia_cliente("a", avisos=avisos)
    assert inv.alta_conexion("a", "os", "opensearch", {"url": "https://os.example"}, con_secreto=False) == ""
    assert inv.alta_conexion("a", "os2", "opensearch", {"url": "https://os.example"}) == "CENT_A_OS2"


def test_escribe_secreto(tmp_path: Path) -> None:
    ruta = tmp_path / "secretos.env"
    escribe_secreto(ruta, "UNO", "1")
    assert ruta.read_text() == "UNO=1\n" and ruta.stat().st_mode & 0o777 == 0o600
    ruta.write_text("# nota UNO=no\nOTRO = a=b\n\nUNO=1\nUNO=viejo")
    ruta.chmod(0o644)
    escribe_secreto(ruta, "UNO", " 2 ")
    assert ruta.read_text() == "# nota UNO=no\nOTRO = a=b\n\nUNO=2"
    assert ruta.stat().st_mode & 0o777 == 0o600
    escribe_secreto(ruta, "NUEVO", "n")
    assert ruta.read_text() == "# nota UNO=no\nOTRO = a=b\n\nUNO=2\nNUEVO=n\n"
    valores = lee_secretos(tmp_path / "centinela.toml")
    assert valores["UNO"] == "2" and valores["OTRO"] == "a=b"
    antes = ruta.read_text()
    for nombre, valor in (("X", "a\nY=1"), ("X", "a\u2028b"), ("X", "  "), ("x y", "a"), ("A=B", "a")):
        with pytest.raises(ConfigError) as e:
            escribe_secreto(ruta, nombre, valor)
        assert "Y=1" not in str(e.value)
    assert ruta.read_text() == antes and not list(tmp_path.glob(".secretos-*"))


def test_los_secretos_no_llegan_a_la_base(inv: Inventario, tmp_path: Path) -> None:
    inv.alta_cliente("acme", "ACME")
    nombre = inv.alta_conexion("acme", "cf", "cloudflare", {})
    escribe_secreto(tmp_path / "secretos.env", nombre, "valor-muy-secreto")
    inv.alta_servicio("acme", "web", {"conexion": "cf", "waf": "cloudflare", "zona": "a" * 32})
    assert b"valor-muy-secreto" not in b"".join(f.read_bytes() for f in tmp_path.glob("s.db*"))


# --- el ciclo con el inventario ------------------------------------------------------


def escribe(ruta: Path, filas: list[tuple[int, dict[str, Any]]]) -> None:
    ruta.write_text("\n".join(json.dumps({"tiempo": t, **e}) for t, e in filas))


def monta(
    tmp_path: Path, historico: Any, clientes: dict[str, dict[str, Any]], *, entorno: Any = None, **mas: Any
) -> Centinela:
    """Cada cliente con su fichero: una semana de histórico y un escáner en la ventana ``FIN``."""
    bd = Almacen(tmp_path / "s.db")
    inv = Inventario(bd)
    for c, opciones in clientes.items():
        inv.alta_cliente(c, c, **opciones)
        fichero(inv, c, tmp_path / f"{c}.jsonl")
        escribe(tmp_path / f"{c}.jsonl", [*historico, *((FIN, e) for e in ventana("escaner", 40))])
    central = Centinela(config_soc(base(tmp_path, **mas), bd), entorno or {}, almacen=bd)
    for s in central.cfg.servicios.values():
        _carga_de_golpe(central, s, FIN)
    return central


def test_fallo_en_un_cliente_no_detiene_a_otro(tmp_path: Path, historico: Any) -> None:
    c = monta(tmp_path, historico, {"acme": {}, "globex": {}})
    (tmp_path / "acme.jsonl").unlink()
    assert c.ciclo(FIN + 600) == 1
    (p,) = c.bd.propuestas()
    assert (p["cliente"], p["servicio"], p["prioridad"]) == ("globex", "globex/web", 1)


def test_un_fallo_imprevisto_tampoco(tmp_path: Path, historico: Any, monkeypatch: Any, caplog: Any) -> None:
    c = monta(tmp_path, historico, {"acme": {}, "globex": {}})
    original, mensaje = c.pendientes, "-".join(["secreto", "que", "no", "debe", "salir"])

    def rompe(s: Any, ahora: int) -> list[int]:
        if s.cliente == "acme":
            raise TypeError(mensaje)
        return original(s, ahora)

    monkeypatch.setattr(c, "pendientes", rompe)
    assert c.ciclo(FIN + 600) == 1 and [p["cliente"] for p in c.bd.propuestas()] == ["globex"]
    assert "TypeError" in caplog.text and mensaje not in caplog.text


def test_usar_llm_desactivado_no_llama_al_modelo(tmp_path: Path, historico: Any, servidor: Any) -> None:
    servidor.responde = lambda _: (200, {"message": {"content": '{"veredicto":"duda","explicacion":"x"}'}})
    llm = {"tipo": "ollama", "modelo": "m", "url": servidor.url}
    c = monta(tmp_path, historico, {"acme": {"usar_llm": False}}, llm=llm)
    assert c.llm and c.ciclo(FIN + 600) == 0
    assert servidor.peticiones == [] and "veredicto" not in c.bd.propuestas()[0]["datos"]


@pytest.mark.parametrize(("regla", "veredicto", "sensible", "esperada"), [
    (True, None, False, 1), (True, "ataque", False, 1), (True, "duda", False, 1), (False, None, True, 1),
    (False, "benigno", True, 1), (False, None, False, 3), (False, "duda", False, 3), (False, "ataque", False, 2),
    (False, "benigno", False, 2),
])  # fmt: skip
def test_prioridad(regla: bool, veredicto: str | None, sensible: bool, esperada: int) -> None:
    assert prioridad(regla, veredicto, {"puerta_sensible": sensible}) == esperada


def test_avisos_al_soc_y_al_cliente(tmp_path: Path, historico: Any, servidor: Any, capsys: Any) -> None:
    avisos = [{"tipo": "webhook", "url_env": "CENT_ACME_HOOK"}]
    c = monta(tmp_path, historico, {"acme": {"avisos": avisos}, "globex": {}},
              entorno={"CENT_ACME_HOOK": servidor.url + "/acme"})  # fmt: skip
    assert c.ciclo(FIN + 600) == 0
    assert [(p["ruta"], p["json"]["servicio"]) for p in servidor.peticiones] == [("/acme", "acme/web")]
    salida = capsys.readouterr().out
    assert "[acme/web]" in salida and "[globex/web]" in salida


def test_canal_de_cliente_mal_puesto_no_calla_al_soc(
    tmp_path: Path, historico: Any, capsys: Any, servidor: Any
) -> None:
    avisos = [{"tipo": "slack", "url_env": "CENT_ACME_HOOK"}]
    c = monta(tmp_path, historico, {"acme": {"avisos": avisos}, "globex": {}})
    assert c.ciclo(FIN + 600) == 1
    assert capsys.readouterr().out.count("[acme/web]") == 1
    # queda pendiente solo para el canal roto: el SOC no lo recibe otra vez
    assert [p["servicio"] for p in c.bd.sin_avisar()] == ["acme/web"]
    assert c.avisa() == 1 and "[acme/web]" not in capsys.readouterr().out
    assert [f["canal"] for f in c.bd.fallos_aviso("acme")] == ["cliente:slack:CENT_ACME_HOOK"]

    c.recarga(c.cfg, {"CENT_ACME_HOOK": servidor.url})
    assert c.avisa() == 0 and not c.bd.sin_avisar() and c.bd.fallos_aviso("acme") == []
    assert len(servidor.peticiones) == 1 and "[acme/web]" not in capsys.readouterr().out


def test_decisiones_con_usuario_y_permisos(tmp_path: Path, historico: Any) -> None:
    c = monta(tmp_path, historico, {"acme": {}, "globex": {}})
    c.ciclo(FIN + 600)
    a = Acceso(c.bd)
    ana = a.alta_usuario("ana", CLAVE, "analista", ["acme"])
    leo = a.alta_usuario("leo", CLAVE, "lectura", ["acme"])
    jefa = a.alta_usuario("jefa", CLAVE, "admin")
    suya, ajena = (c.bd.propuestas(clientes=[x])[0]["id"] for x in ("acme", "globex"))

    for accion in (
        lambda: c.decide(ana, ajena, "rechazar", ""),
        lambda: c.asigna(ana, ajena, ana),
        lambda: c.comenta(ana, ajena, "x"),
    ):
        with pytest.raises(NoExisteError):
            accion()
    with pytest.raises(PermisoError):
        c.decide(leo, suya, "aprobar", "")
    with pytest.raises(PermisoError):
        c.comenta(leo, suya, "x")
    with pytest.raises(CentinelaError, match="no puede decidir"):
        c.asigna(jefa, suya, leo)
    with pytest.raises(CentinelaError, match="desconocida"):
        c.decide(ana, suya, "borrar", "")
    with pytest.raises(CentinelaError, match="solo funciona con Cloudflare"):
        c.decide(ana, suya, "aplicar", "")
    for texto in (" ", "a" * 2001):
        with pytest.raises(CentinelaError, match="nota"):
            c.comenta(ana, suya, texto)

    c.asigna(jefa, suya, ana)
    assert c.bd.propuesta(suya)["asignada"] == "ana"
    c.asigna(ana, suya, None)
    c.comenta(ana, suya, " revisado con el cliente ")
    assert [(n["usuario"], n["texto"]) for n in c.bd.notas(suya)] == [("ana", "revisado con el cliente")]
    assert c.decide(ana, suya, "aprobar", "claro")
    assert c.decide(jefa, ajena, "rechazar", "es suyo") is None
    assert [(x["persona"], x["accion"]) for x in c.bd.auditoria(suya)] == [
        ("jefa", "asignada"), ("ana", "sin asignar"), ("ana", "aprobada"),
    ]  # fmt: skip
    assert c.bd.auditoria(ajena)[0]["persona"] == "jefa"


def test_token_de_cloudflare_por_cliente(tmp_path: Path) -> None:
    cuenta = CuentaDemo(1_800_000_000 // 600 * 600 + 300, por_ventana=60)
    try:
        bd = Almacen(tmp_path / "s.db")
        inv = Inventario(bd)
        inv.alta_cliente("acme", "ACME")
        inv.alta_conexion("acme", "logs", "fichero", {"ruta": "x"})
        inv.alta_conexion("acme", "cf", "cloudflare", {})
        inv.alta_servicio("acme", "web", {
            "conexion": "logs", "conexion_waf": "cf", "waf": "cloudflare", "zona": "a" * 32, "permite_aplicar": True,
        })  # fmt: skip
        cfg = base(tmp_path, cloudflare={"url": cuenta.url, "permitir_aplicar": True, "secreto_env": "GLOBAL"})
        # el global no vale: si se usara, la cuenta respondería 403
        c = Centinela(config_soc(cfg, bd), {"GLOBAL": "malo", "CENT_ACME_CF": "demo"}, almacen=bd)
        assert c.puede_aplicar("acme/web")
        pid = bd.crea_propuesta("acme/web", 600, "con_regla", "f", Regla.de({"asn": 64500}), {}, cliente="acme")
        c.aprueba(pid, "ana", "", aplicar=True)
        assert len(cuenta.reglas["a" * 32]) == 1
        assert bd.propuesta(pid)["aplicada"]["secreto"] == "CENT_ACME_CF"

        # dado de baja el cliente, la regla se sigue pudiendo retirar con su token
        bd.revisa(pid, "rechazada", "ana", "")
        inv.baja_cliente("acme")
        c.recarga(config_soc(cfg, bd))
        assert c.cfg.servicios == {} and c.ciclo(1_800_000_000) == 0
        assert cuenta.reglas["a" * 32] == []

        # sin token propio se usa el global
        assert c.aplicador("cloudflare", "NO_ESTA") is c.aplicador("cloudflare")
    finally:
        cuenta.cierra()


def test_recarga_fallida_no_deja_a_medias(tmp_path: Path) -> None:
    c = Centinela(base(tmp_path), {})
    anterior = c.cfg
    with pytest.raises(ConfigError):
        c.recarga(base(tmp_path, avisos=[{"tipo": "slack", "url_env": "NO"}]))
    assert c.cfg is anterior


# --- línea de órdenes --------------------------------------------------------------


@pytest.fixture
def toml(tmp_path: Path) -> list[str]:
    f = tmp_path / "c.toml"
    f.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/s.db"\n')
    return ["-c", str(f)]


def test_cli_clientes_y_usuarios(toml: list[str], capsys: Any, monkeypatch: Any) -> None:
    assert main([*toml, "clientes"]) == 0 and main([*toml, "usuarios", "lista"]) == 0
    assert "No hay clientes" in capsys.readouterr().out
    assert main([*toml, "clientes", "alta", "acme", "--nombre", "ACME", "--sin-llm"]) == 0
    assert main([*toml, "clientes", "alta", "local", "--nombre", "x"]) == 2
    assert main([*toml, "clientes", "lista"]) == 0
    assert "acme  ACME  activo  0 servicios  sin modelo" in capsys.readouterr().out

    claves = iter([CLAVE, CLAVE, CLAVE, "no coincide", "corta", "corta", CLAVE, CLAVE])
    monkeypatch.setattr("getpass.getpass", lambda _: next(claves))
    alta = [*toml, "usuarios", "alta", "ana", "--rol", "analista", "--clientes", "acme"]
    assert main(alta) == 0
    assert main([*toml, "usuarios", "clave", "ana"]) == 2 and "coinciden" in capsys.readouterr().err
    assert main([*toml, "usuarios", "clave", "ana"]) == 2 and "12" in capsys.readouterr().err
    assert main([*toml, "usuarios", "clave", "ana"]) == 0
    assert main([*toml, "usuarios", "clave", "nadie"]) == 2
    assert main([*toml, "usuarios", "baja", "ana"]) == 0 and main([*toml, "usuarios"]) == 0
    assert "ana  analista  clientes: acme  de baja" in capsys.readouterr().out
    assert main([*toml, "clientes", "baja", "acme"]) == 0 and main([*toml, "clientes"]) == 0
    assert "de baja" in capsys.readouterr().out


def test_cli_del_modo_soc_necesita_el_modo(tmp_path: Path, capsys: Any) -> None:
    f = tmp_path / "c.toml"
    f.write_text(
        f'base_datos = "{tmp_path}/c.db"\n[servicios.tienda]\nwaf = "aws"\n'
        f'[servicios.tienda.fuente]\ntipo = "fichero"\nruta = "x"\n'
    )
    soc = tmp_path / "soc.toml"
    soc.write_text('modo = "soc"\n')
    assert main(["-c", str(soc), "panel", "--no-abrir"]) == 2 and "modo local" in capsys.readouterr().err
    assert soc.read_text() == 'modo = "soc"\n'
    for orden in (["clientes"], ["usuarios"]):
        assert main(["-c", str(f), *orden]) == 2
        assert "modo SOC" in capsys.readouterr().err
    # copiar y exportar valen en los dos modos
    assert main(["-c", str(f), "copia", str(tmp_path / "copia.db")]) == 0
    assert main(["-c", str(f), "exportar", "--desde", "2020-01-01"]) == 0


def test_cli_ordenes_con_cliente_y_servicio(toml: list[str], tmp_path: Path, capsys: Any, monkeypatch: Any) -> None:
    ahora = 1_800_000_000 // 600 * 600
    monkeypatch.setattr(time, "time", lambda: ahora + 1.0)  # sin depender del reloj real
    escribe(tmp_path / "t.jsonl", [(ahora - 600, e) for e in ventana("tranquila", 1)])
    inv = Inventario(Almacen(tmp_path / "s.db"))
    inv.alta_cliente("acme", "ACME")
    fichero(inv, "acme", tmp_path / "t.jsonl")
    Acceso(inv.bd).alta_usuario("ana", CLAVE, "analista", ["acme"])
    Acceso(inv.bd).alta_usuario("leo", CLAVE, "lectura", ["acme"])
    regla = Regla.de({"asn": 64500})
    datos = {"saltos": [], "senales": {}, "medidas": {}, "cobertura": 1, "colateral_sup": 0, "motivo": ""}
    pid = inv.bd.crea_propuesta("acme/web", ahora, "con_regla", "f", regla, datos, cliente="acme")

    assert main([*toml, "comprobar"]) == 0 and "acme/web" in capsys.readouterr().out
    assert main([*toml, "ejecutar"]) == 0 and main([*toml, "salud"]) == 0
    assert main([*toml, "rutas", "--servicio", "acme/web"]) == 0
    assert main([*toml, "propuestas", "--servicio", "acme/web"]) == 0 and pid in capsys.readouterr().out
    assert main([*toml, "ver", pid, "--solo-regla"]) == 0
    decide = [*toml, "aprobar", pid, "--motivo", "ok", "--persona"]
    for quien in ("Ana García", "leo"):
        assert main([*decide, quien]) == 2
    assert inv.bd.propuesta(pid)["estado"] == PENDIENTE
    despliegue = [*toml, "despliegue", "--servicio", "acme/web", "--motivo", "v2", "--persona"]
    assert main([*despliegue, "leo"]) == 2 and main([*despliegue, "ana"]) == 0
    assert main([*decide, "ana"]) == 0 and main([*toml, "informe"]) == 0

    inv.bd.bd.execute("UPDATE servicios SET config='{}'")
    capsys.readouterr()
    assert main([*toml, "salud"]) == 1 and "acme/web: MAL" in capsys.readouterr().out
    assert main([*toml, "comprobar"]) == 1 and main([*toml, "ejecutar"]) == 1


def test_bucle_recoge_las_altas(toml: list[str], tmp_path: Path, monkeypatch: Any) -> None:
    import signal
    import threading

    vistos: list[list[str]] = []
    para: list[threading.Event] = []

    class Evento(threading.Event):
        def __init__(self) -> None:
            super().__init__()
            para.append(self)

        def wait(self, timeout: float | None = None) -> bool:
            if len(vistos) == 1:
                inv = Inventario(Almacen(tmp_path / "s.db"))
                inv.alta_cliente("acme", "ACME")
                fichero(inv, "acme", tmp_path / "t.jsonl")
            else:
                self.set()
            return True

    monkeypatch.setattr("centinela.cli.threading.Event", Evento)
    monkeypatch.setattr(signal, "signal", lambda *_: None)
    monkeypatch.setattr(Centinela, "ciclo", lambda self: vistos.append(list(self.cfg.servicios)) or 0)
    assert main([*toml, "ejecutar", "--bucle"]) == 0
    assert vistos == [[], ["acme/web"]]


def test_exportar_y_copia(toml: list[str], tmp_path: Path, capsys: Any) -> None:
    bd = Almacen(tmp_path / "s.db")
    a = bd.crea_propuesta("a/web", 600, "con_regla", "f", Regla.de({"asn": 64500}), {"motivo": "ñ"}, cliente="a")
    b = bd.crea_propuesta("b/web", 600, "sin_regla", "f", None, {}, cliente="b")
    bd.anota(a, "ana", "aprobada", "claro")
    bd.anota(b, "bea", "rechazada", "no")
    capsys.readouterr()

    assert main([*toml, "exportar", "--desde", "2020-01-01", "--cliente", "a"]) == 0
    filas = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [(f["tipo"], f["cliente"]) for f in filas] == [("propuesta", "a"), ("decision", "a")]
    assert filas[0]["regla"] == {"asn": 64500} and filas[0]["datos"]["motivo"] == "ñ"
    assert (filas[1]["persona"], filas[1]["accion"], filas[1]["propuesta"]) == ("ana", "aprobada", a)
    assert main([*toml, "exportar", "--desde", "2020-01-01T00:00:00+02:00"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 4
    assert main([*toml, "exportar", "--desde", "2999-01-01"]) == 0 and capsys.readouterr().out == ""
    assert main([*toml, "exportar", "--desde", "ayer"]) == 2

    destino = tmp_path / "copias" / "hoy.db"
    for _ in range(2):  # la segunda sustituye a la primera
        assert main([*toml, "copia", str(destino)]) == 0
    assert destino.stat().st_mode & 0o777 == 0o600 and not list(destino.parent.glob(".copia-*"))
    otra = Almacen(destino)
    assert len(otra.propuestas()) == 2 and len(otra.historial()) == 2
    assert main([*toml, "copia", str(tmp_path / "s.db")]) == 2
    assert main([*toml, "copia", str(tmp_path)]) == 2
    assert len(bd.propuestas()) == 2
