"""El ciclo ante fallos: ataques que vuelven, ventanas ilegibles, respuestas perdidas y avisos que no salen."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from centinela.almacen import APROBADA, CADUCADA, DIA, ILEGIBLE, RECHAZADA, Almacen
from centinela.config import carga, interpreta
from centinela.errores import CentinelaError, FuenteError, ServicioExternoError
from centinela.inventario import Inventario
from centinela.modelo import ConstructorVentana, Normalizador, Regla
from centinela.panel import Panel
from centinela.servicio import INTENTOS_VENTANA, NO_ANALIZADA, Centinela
from centinela.vigia import MAX_FALLOS_CARGA, Configuracion, Vigia

ZONA = "a" * 32
T = 1_800_000_000 // 600 * 600


class Fuente:
    def __init__(self) -> None:
        self.registros: list[dict[str, Any]] = []
        self.error: Exception | None = None

    def lee(self, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        if self.error:
            raise self.error
        yield from self.registros


class Waf:
    """Una zona de Cloudflare de mentira, que puede perder respuestas o negarse."""

    def __init__(self) -> None:
        self.puestas: dict[str, dict[str, str]] = {}
        self.pierde_respuesta = False
        self.rechaza = 0
        self.caido = False

    def aplica(self, zona: str, ref: str, expresion: str, accion: str, descripcion: str) -> dict[str, str]:
        if self.rechaza:
            raise ServicioExternoError("no", self.rechaza)
        self.puestas[ref] = {"ref": ref, "descripcion": descripcion, "zona": zona, "conjunto": "c", "regla": "r" + ref}
        if self.pierde_respuesta:
            raise ServicioExternoError("se ha cortado la conexión")
        return {"zona": zona, "conjunto": "c", "regla": "r" + ref}

    def reglas(self, zona: str) -> list[dict[str, str]]:
        if self.caido:
            raise ServicioExternoError("caído", 500)
        return [dict(r) for r in self.puestas.values() if r["zona"] == zona]

    def retira(self, donde: Any) -> None:
        if self.caido:
            raise ServicioExternoError("caído", 500)
        self.puestas = {k: v for k, v in self.puestas.items() if v["regla"] != donde["regla"]}


def registro(n: int = 1, **mas: Any) -> dict[str, Any]:
    fila = {"ip": "1.1.1.1", "asn": 64500, "ja4": "", "ua": "Chrome/1", "metodo": "GET", "ruta": "/x", "estado": 200}
    return {**fila, "n": n, **mas}


def configura(tmp_path: Path, **servicio: Any) -> Any:
    web = {
        "waf": "cloudflare", "zona": ZONA, "rutas": ["/x", "/login"], "permite_aplicar": True,
        "fuente": {"tipo": "fichero", "ruta": "no-existe"}, **servicio,
    }  # fmt: skip
    return interpreta({
        "base_datos": str(tmp_path / "c.db"), "cloudflare": {"secreto_env": "T", "permitir_aplicar": True},
        "servicios": {"web": web},
    })  # fmt: skip


@pytest.fixture
def monta(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    abiertos: list[Centinela] = []

    def hace(**servicio: Any) -> tuple[Centinela, Waf, Fuente]:
        c = Centinela(configura(tmp_path, **servicio), {"T": "t"}, consola=False)
        waf, fuente = Waf(), Fuente()
        monkeypatch.setattr(c, "aplicador", lambda nombre, secreto_env="": waf)
        monkeypatch.setattr(c, "fuente", lambda s: fuente)
        abiertos.append(c)
        return c, waf, fuente

    yield hace
    for c in abiertos:
        c.bd.cierra()


def propone(c: Centinela, ventana: int = T, firma: str = "f") -> str:
    return c.bd.crea_propuesta("web", ventana, "alerta_con_regla", firma, Regla.de({"asn": 64666}), DATOS)


DATOS: dict[str, Any] = {"saltos": [], "senales": {}, "medidas": {}, "cobertura": 1.0, "colateral_sup": 0.0}


def acciones(c: Centinela, pid: str) -> list[tuple[str, str]]:
    return [(x["persona"], x["accion"]) for x in c.bd.auditoria(pid)]


# --- C1: una regla vencida no silencia el ataque que vuelve -----------------------


def test_una_regla_caducada_no_aparta_trafico_ni_calla_la_alerta(monta: Any) -> None:
    c, _, _ = monta()
    pid = propone(c)
    c.bd.revisa(pid, APROBADA, "ana", "", T + 3_600)
    assert [p["id"] for p in c.bd.activas("web", T + 600)] == [pid]
    assert c.bd.repetida("web", "f", 0, T + 600) == pid
    # vencida, aunque todavía no haya pasado el ciclo que la marca
    assert c.bd.activas("web", T + 7_200) == [] and c.bd.repetida("web", "f", 0, T + 7_200) is None
    c.bd.caduca_aprobadas(T + 7_200)
    assert c.bd.activas("web", T + 600) == [] and c.bd.repetida("web", "f", 0, T + 600) is None


def test_una_pendiente_que_sigue_se_recuerda(monta: Any) -> None:
    c, _, _ = monta()
    pid = propone(c)
    c.bd.marca_entrega(pid, "x")
    c.bd.marca_avisada(pid)
    assert not c.bd.recuerda(pid, T + 3_600, 4 * 3_600)
    assert c.bd.recuerda(pid, T + 4 * 3_600, 4 * 3_600)
    assert [p["id"] for p in c.bd.sin_avisar()] == [pid] and c.bd.entregados(pid) == set()
    assert not c.bd.recuerda(pid, T + 5 * 3_600, 4 * 3_600)


# --- C10: una ventana que no hay manera de leer -----------------------------------


def test_ventana_ilegible_se_salta_y_avisa(monta: Any) -> None:
    c, _, fuente = monta(max_eventos=1_000)
    s = c.cfg.servicios["web"]
    fuente.registros = [registro()] * 1_001
    for _ in range(INTENTOS_VENTANA - 1):
        assert c.ciclo(T + 900) == 1 and c.bd.ultima_ventana(s.nombre) is None
    assert c.ciclo(T + 900) == 0
    assert c.bd.ultimas_decisiones(s.nombre, 1)[0][2] == ILEGIBLE
    (p,) = c.bd.propuestas()
    assert p["decision"] == NO_ANALIZADA and p["prioridad"] == 1 and p["regla"] is None
    assert "posible ataque volumétrico" in p["datos"]["motivo"]
    assert c.bd.analizadas(s.nombre, 0, T + DIA) == 0


def test_la_fuente_caida_no_se_salta_ventanas(monta: Any) -> None:
    c, _, fuente = monta()
    fuente.error = FuenteError("sin conexión")
    for _ in range(INTENTOS_VENTANA + 2):
        c._espera.clear()
        assert c.ciclo(T + 900) == 1
    assert c.bd.ultima_ventana("web") is None and not c.bd.propuestas()


def test_un_servicio_que_falla_se_reintenta_cada_vez_mas_tarde(monta: Any, monkeypatch: Any) -> None:
    c, _, fuente = monta()
    fuente.error = FuenteError("sin conexión")
    llamadas: list[int] = []
    original = c.pendientes
    monkeypatch.setattr(c, "pendientes", lambda s, t: llamadas.append(t) or original(s, t))
    for _ in range(4):
        assert c.ciclo(T + 900) == 1  # aunque no lo intente, sigue contando como caído
    assert len(llamadas) == 2 and "web" in c.errores


# --- C12 y C7: el final del ciclo -------------------------------------------------


def test_un_fallo_al_final_del_ciclo_no_impide_lo_demas(monta: Any, monkeypatch: Any) -> None:
    c, _, _ = monta()
    hechas: list[str] = []

    def rompe() -> int:
        raise RuntimeError("secreto-que-no-sale")

    monkeypatch.setattr(c, "retira_vencidas", rompe)
    monkeypatch.setattr(c, "avisa", rompe)
    monkeypatch.setattr(c.bd, "purga", lambda t: hechas.append("purga"))
    assert c.ciclo(T + 900) == 2 and hechas == ["purga"]


def test_cada_servicio_conserva_su_historico(tmp_path: Path, monta: Any) -> None:
    c, _, fuente = monta(dias_base=3)
    vacia = ConstructorVentana(c._norm["web"]).trafico()
    with c.bd.transaccion():
        for servicio in ("web", "de-baja"):
            for dias in (2, 10):
                c.bd.guarda_ventana(servicio, T - dias * DIA, vacia, "historico")
    fuente.registros = [registro()]
    c.ciclo(T)
    assert c.bd.primera_ventana("web") == T - 2 * DIA
    assert c.bd.primera_ventana("de-baja") == T - 10 * DIA


def test_tras_una_parada_larga_se_rellena_el_hueco(monta: Any) -> None:
    c, _, fuente = monta(dias_base=3)
    s = c.cfg.servicios["web"]
    with c.bd.transaccion():
        c.bd.guarda_ventana("web", T - 3 * DIA, ConstructorVentana(c._norm["web"]).trafico(), "historico")
    fuente.registros = [registro()]
    ahora = T + 900
    hueco = c.hueco(s, ahora)
    assert hueco and hueco[0] == T - 3 * DIA + 600 and hueco[-1] < c.pendientes(s, ahora)[0]
    assert c.rellena(s, ahora) == len(hueco) and c.hueco(s, ahora) == [] and not c.bd.propuestas()


# --- C2: cambiar cómo se agrupa el tráfico ----------------------------------------


def test_historico_agrupado_de_otra_forma_no_se_usa(monta: Any) -> None:
    c, _, fuente = monta()
    s = c.cfg.servicios["web"]
    vacia = ConstructorVentana(c._norm["web"]).trafico()
    with c.bd.transaccion():
        c.bd.guarda_ventana("web", T - 600, vacia, "historico", "r:otra|u:otra")
    assert c._ignorados(s, T) == ["ruta", "ua"] and c.historico_desfasado(s, T) == 1
    fuente.registros = [registro()]
    assert c.recarga_historico(s, ahora=T) == (1, 0)
    assert c._ignorados(s, T) == [] and c.historico_desfasado(s, T) == 0


# --- puntos 3 a 6: crear y quitar reglas ------------------------------------------


def test_se_apunta_quien_la_crea(monta: Any) -> None:
    c, waf, _ = monta()
    pid = propone(c)
    c.aprueba(pid, "admin", "claro", aplicar=True)
    assert acciones(c, pid) == [("admin", "aprobada"), ("admin", "aplicando"), ("admin", "aplicada")]
    descripcion = waf.puestas[f"centinela_{pid}"]["descripcion"]
    assert "aprobada por admin, aplicada por admin" in descripcion and c.bd.instancia() in descripcion


def test_respuesta_perdida_la_regla_no_queda_huerfana(monta: Any) -> None:
    c, waf, _ = monta()
    pid = propone(c)
    waf.pierde_respuesta = True
    with pytest.raises(ServicioExternoError):
        c.aprueba(pid, "ana", "", aplicar=True)
    assert waf.puestas and c.bd.propuesta(pid)["aplicada"]["pendiente"]
    assert c.reconcilia() == 0
    assert not c.bd.propuesta(pid)["aplicada"].get("pendiente") and acciones(c, pid)[-1] == ("ana", "aplicada")


def test_respuesta_perdida_y_rechazada_se_quita(monta: Any) -> None:
    c, waf, _ = monta()
    pid = propone(c)
    waf.pierde_respuesta = True
    with pytest.raises(ServicioExternoError):
        c.aprueba(pid, "ana", "", aplicar=True)
    c.bd.revisa(pid, RECHAZADA, "luis", "era un cliente")
    waf.caido = True
    assert c.retira_vencidas() == 1 and c.bd.propuesta(pid)["aplicada"]["error"]
    assert c.reconcilia() == 1
    waf.caido = False
    assert c.retira_vencidas() == 0 and waf.puestas == {} and c.bd.propuesta(pid)["aplicada"] is None
    assert acciones(c, pid)[-1] == ("luis", "retirada")


def test_un_no_rotundo_no_deja_intencion_y_una_que_no_llego_se_olvida(monta: Any, monkeypatch: Any) -> None:
    c, waf, _ = monta()
    pid = propone(c)
    waf.rechaza = 403
    with pytest.raises(ServicioExternoError):
        c.aprueba(pid, "ana", "", aplicar=True)
    assert c.bd.propuesta(pid)["aplicada"] is None and acciones(c, pid)[-1] == ("ana", "no aplicada")
    waf.rechaza = 502
    with pytest.raises(ServicioExternoError):
        c.aprueba(pid, "ana", "", aplicar=True)
    assert c.reconcilia() == 0 and c.bd.propuesta(pid)["aplicada"]["pendiente"]  # aún puede aparecer
    despues = time.time() + 301
    monkeypatch.setattr(time, "time", lambda: despues)
    assert c.reconcilia() == 0 and c.bd.propuesta(pid)["aplicada"] is None


def test_reglas_del_waf_que_nadie_respalda(monta: Any) -> None:
    c, waf, _ = monta()
    propia = f"Centinela x [inst:{c.bd.instancia()}]"
    waf.aplica(ZONA, "centinela_00000000", "x", "log", propia)
    waf.aplica(ZONA, "centinela_11111111", "x", "log", "de otra instalación [inst:ffffffff]")
    waf.aplica(ZONA, "a_mano", "x", "log", "x")
    pid = propone(c)
    c.bd.revisa(pid, APROBADA, "ana", "", T)
    c.bd.caduca_aprobadas(T + 1)
    waf.aplica(ZONA, f"centinela_{pid}", "x", "log", propia)
    assert c.reconcilia() == 0 and c.bd.propuesta(pid)["estado"] == CADUCADA
    assert sorted(waf.puestas) == ["a_mano", "centinela_11111111"]


def test_sin_permiso_del_servicio_no_se_toca_el_waf(monta: Any) -> None:
    c, waf, _ = monta(permite_aplicar=False)
    pid = propone(c)
    assert not c.puede_aplicar("web")
    with pytest.raises(CentinelaError, match="permite_aplicar"):
        c.aprueba(pid, "ana", "", aplicar=True)
    assert waf.puestas == {} and c.bd.propuesta(pid)["estado"] == "pendiente"


@pytest.mark.parametrize("accion", ["managed_challenge", "block"])
def test_lo_que_nota_el_visitante_pide_permiso_y_dos_personas(monta: Any, accion: str) -> None:
    permisos = {"permite_bloqueo": True} if accion == "block" else {}
    c, waf, _ = monta(opciones_waf={"accion": accion}, **permisos)
    pid = propone(c)
    with pytest.raises(CentinelaError, match="permite_afectar_visitantes"):
        c.aprueba(pid, "ana", "", aplicar=True)
    c, waf, _ = monta(opciones_waf={"accion": accion}, permite_afectar_visitantes=True, **permisos)
    with pytest.raises(CentinelaError, match="doble aprobación"):
        c.aprueba(pid, "ana", "", aplicar=True)
    c.aprueba(pid, "ana", "")
    with pytest.raises(CentinelaError, match="otra persona"):
        c.aprueba(pid, "ana", "", aplicar=True)
    assert waf.puestas == {}
    c.aprueba(pid, "luis", "", aplicar=True)
    assert (
        len(waf.puestas) == 1
        and "aprobada por ana, aplicada por luis" in waf.puestas[f"centinela_{pid}"]["descripcion"]
    )


# --- C13: un canal caído ----------------------------------------------------------


def test_un_canal_caido_se_prueba_una_vez_por_pasada_y_con_espera(monta: Any, monkeypatch: Any) -> None:
    c, _, _ = monta()
    intentos: list[str] = []

    class Caido:
        def envia(self, p: Any, regla: Any) -> None:
            intentos.append(p["id"])
            raise CentinelaError("no contesta")

    monkeypatch.setattr(c, "_canales_de", lambda cliente: [("global:webhook:X", Caido())])
    for i in range(3):
        propone(c, T, str(i))
    assert c.avisa() == 3 and len(intentos) == 1
    assert c.avisa() == 3 and len(intentos) == 2  # el primer fallo se reintenta enseguida
    assert c.avisa() == 3 and len(intentos) == 2  # después se espera
    assert c.bd.atascados(int(time.time()) + 1) == 3


def test_esquema_5_guarda_el_identificador_de_la_instalacion(tmp_path: Path) -> None:
    a, b = Almacen(tmp_path / "a.db"), Almacen(tmp_path / "b.db")
    assert a.instancia() != b.instancia() and len(a.instancia()) == 8
    a.cierra()
    b.cierra()


# --- C11, C13, C17 y C25: el vigía y sus conexiones -------------------------------


def soc(tmp_path: Path, servidor_url: str) -> tuple[Configuracion, Almacen]:
    ruta = tmp_path / "c.toml"
    ruta.write_text(f'modo = "soc"\nbase_datos = "{tmp_path}/s.db"\nred = {{ permitidos = ["127.0.0.1"] }}\n')
    configuracion = Configuracion(ruta, carga(ruta))
    bd = configuracion.abre()
    inv = Inventario(bd)
    inv.alta_cliente("acme", "ACME")
    inv.alta_conexion("acme", "logs", "fichero", {"ruta": str(tmp_path / "no-esta.jsonl")})
    inv.alta_servicio("acme", "web", {"conexion": "logs", "waf": "aws"})
    return configuracion, bd


def test_la_carga_del_historico_se_reintenta_sin_limite(tmp_path: Path) -> None:
    configuracion, bd = soc(tmp_path, "")
    vigia = Vigia(configuracion)
    esperas = []
    for i in range(1, 7):
        vigia.pasada(bd)
        veces, no_antes = vigia._fallos["acme/web"]
        assert veces == i
        esperas.append(no_antes - time.monotonic())
        assert ("acme/web" in vigia.cargando) == (i < MAX_FALLOS_CARGA)  # después se vigila con lo que haya
        vigia.pasada(bd)  # dentro de la espera no se insiste
        assert vigia._fallos["acme/web"][0] == i
        vigia._fallos["acme/web"] = veces, 0
    assert esperas == sorted(esperas) and "histórico" in vigia.errores["acme/web"]
    bd.cierra()


def test_el_vigia_rellena_el_hueco_al_arrancar_y_lo_dice(tmp_path: Path) -> None:
    configuracion, bd = soc(tmp_path, "")
    ahora = int(time.time())
    registros = tmp_path / "no-esta.jsonl"
    registros.write_text("")
    with bd.transaccion():
        bd.guarda_ventana(
            "acme/web", ahora // 600 * 600 - 2 * DIA, ConstructorVentana(Normalizador((), ())).trafico(), "historico"
        )
    vigia = Vigia(configuracion)
    vigia.pasada(bd)
    assert "parada" in vigia.notas["acme/web"]
    assert len(bd.procesadas("acme/web", ahora - 3 * DIA, ahora)) >= 144  # la que había y un día de hueco
    bd.cierra()


def test_el_inventario_se_relee_solo_si_cambia_y_las_conexiones_se_reutilizan(tmp_path: Path) -> None:
    configuracion, bd = soc(tmp_path, "")
    primera = configuracion.lee(bd)
    assert configuracion.lee(bd) is primera
    Inventario(bd).cambia_cliente("acme", nombre="Otra")
    assert configuracion.lee(bd) is not primera
    with configuracion.presta() as a:
        pass
    with configuracion.presta() as b:
        assert a is b
    configuracion.cierra()
    bd.cierra()


# --- C18: guardar en el panel mientras carga --------------------------------------


def test_guardar_mientras_carga_no_deja_dos_trabajos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vivos: list[threading.Event] = []

    def trabajo(self: Panel, para: threading.Event) -> None:
        vivos.append(para)
        para.wait(30)

    monkeypatch.setattr(Panel, "_bucle", trabajo)
    panel = Panel(tmp_path / "no-hay.toml")
    panel.arranca()
    primero = panel._hilo
    panel.arranca()
    assert primero and not primero.is_alive() and vivos[0].is_set() and not vivos[1].is_set()
    panel._para.set()


def test_una_carga_de_historico_se_puede_interrumpir(monta: Any) -> None:
    c, _, fuente = monta()
    fuente.registros = [registro()]
    vueltas = iter([False, False, True])
    c.parar = lambda: next(vueltas)
    assert c.carga_historico(c.cfg.servicios["web"], 1, T) == 2


# --- punto 9: tope de tiempo por servicio -----------------------------------------


class Reloj:
    """Cada consulta del reloj monótono adelanta «paso» segundos."""

    def __init__(self, paso: float) -> None:
        self.t, self.paso = 0.0, paso

    def __call__(self) -> float:
        self.t += self.paso
        return self.t


def test_una_ventana_que_no_acaba_de_llegar_se_corta(monta: Any, monkeypatch: Any) -> None:
    c, _, fuente = monta()
    fuente.registros = [registro()] * 2_000
    monkeypatch.setattr(time, "monotonic", Reloj(c.cfg.plazo_servicio_segundos + 1))
    with pytest.raises(FuenteError, match="leer la ventana pasa de"):
        c.lee_ventana(c.cfg.servicios["web"], T)


def test_un_servicio_no_pasa_de_su_tiempo_en_cada_pasada(monta: Any, monkeypatch: Any) -> None:
    c, _, _ = monta()
    hechas: list[int] = []
    monkeypatch.setattr(c, "pendientes", lambda s, t: [T - 1200, T - 600, T])
    monkeypatch.setattr(c, "procesa", lambda s, inicio: hechas.append(inicio) or ("sin_alerta", None))
    monkeypatch.setattr(time, "monotonic", Reloj(c.cfg.plazo_servicio_segundos * 0.6))
    c._vigila(c.cfg.servicios["web"], T + 900)
    assert hechas == [T - 1200]
