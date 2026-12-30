"""El ciclo con lo nuevo: varios servicios a la vez, histórico por rangos y alertas de volumen."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from centinela import motor
from centinela.avisos import redacta
from centinela.config import interpreta
from centinela.errores import FuenteError
from centinela.fuentes import Fichero
from centinela.servicio import Centinela

T = 1_800_000_000 // 86_400 * 86_400 + 43_200
JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"


def linea(t: int, ruta: str = "/", estado: int = 200, n: int = 1, **mas: Any) -> dict[str, Any]:
    base = {"tiempo": t, "ip": "1.1.1.1", "asn": 64500, "ja4": JA4, "ua": "Chrome/1", "metodo": "GET"}
    return {**base, "ruta": ruta, "estado": estado, "n": n, **mas}


def monta(tmp_path: Path, lineas: list[dict[str, Any]], servicios: int = 1, **cfg: Any) -> Centinela:
    ruta = tmp_path / "t.jsonl"
    ruta.write_text("".join(json.dumps(x) + "\n" for x in lineas))
    web = {
        "waf": "cloudflare", "retraso_minutos": 0, "rutas": ["/login"], "rutas_sensibles": ["/login"],
        "fuente": {"tipo": "fichero", "ruta": str(ruta)}, "min_dias_base": 0,
    }  # fmt: skip
    nombres = [f"web{i}" for i in range(servicios)]
    return Centinela(
        interpreta({"base_datos": str(tmp_path / "c.db"), "servicios": dict.fromkeys(nombres, web), **cfg}),
        {}, consola=False,
    )  # fmt: skip


def historia(dias: int = 3, n: int = 100) -> list[dict[str, Any]]:
    """Seis ventanas alrededor de la hora de T en cada uno de los días anteriores."""
    return [linea(T - d * 86_400 + k * 600, n=n) for d in range(dias, 0, -1) for k in range(-3, 3)]


def test_un_pico_de_volumen_avisa_sin_regla(tmp_path: Path) -> None:
    c = monta(tmp_path, [*historia(), linea(T, n=2_000, ruta="/a/0123456789abcdef0123"), linea(T + 600, n=2_000)])
    s = c.cfg.servicios["web0"]
    c.carga_historico(s, 4, T)
    decision, pid = c.procesa(s, T)
    assert decision == motor.ALERTA_VOLUMEN and pid
    p = c.bd.propuesta(pid)
    assert (
        p["regla"] is None and p["datos"]["volumen"]["factor"] == 20 and "multiplicado por 20" in p["datos"]["motivo"]
    )
    ctx = p["datos"]["contexto"]
    assert ctx["asns"][0] == {"asn": 64500, "peticiones": 2000, "nombre": "", "rastreador": False}
    assert ctx["rutas_muestra"] == ["/a/…"] and ctx["ips"] == 1 and p["campana"] == f"{JA4}|64500"
    titulo, _, codigo = redacta(p, None)
    assert "Volumen fuera de lo normal" in titulo and not codigo
    assert c.procesa(s, T + 600) == (motor.ALERTA_VOLUMEN, None)  # la misma alerta, vista otra vez
    assert c.bd.propuesta(pid)["veces"] == 2
    # esas ventanas no sirven de referencia; al decir que era legítimo, vuelven a servir
    assert c.bd.bd.execute("SELECT count(*) FROM ventanas WHERE volumen=1").fetchone()[0] == 2
    c.resuelve(pid, "legitimo", "ana", "campaña")
    assert c.bd.bd.execute("SELECT count(*) FROM ventanas WHERE volumen=1").fetchone()[0] == 0


def test_los_fallos_en_una_ruta_sensible_cuentan_aparte(tmp_path: Path) -> None:
    login = [linea(x["tiempo"], "/login", 200, 40) for x in historia()]
    c = monta(tmp_path, [*historia(n=2_000), *login, linea(T, n=2_000), linea(T, "/login", 401, 600)])
    s = c.cfg.servicios["web0"]
    c.carga_historico(s, 4, T)
    _, pid = c.procesa(s, T)
    pico = c.bd.propuesta(pid or "")["datos"]["volumen"]
    assert pico["ruta"] == "/login" and c.bd.propuesta(pid or "")["prioridad"] == 1


def test_un_actor_conocido_no_cuenta_para_el_volumen(tmp_path: Path) -> None:
    c = monta(tmp_path, [*historia(), linea(T, n=100), linea(T, n=5_000, asn=64600)])
    s = c.cfg.servicios["web0"]
    c.carga_historico(s, 4, T)
    c.bd.alta_actor("web0", 64600, "", "socio", None, "ana")
    assert c.procesa(s, T)[0] != motor.ALERTA_VOLUMEN


def test_varios_servicios_a_la_vez_y_uno_que_no_contesta(tmp_path: Path, monkeypatch: Any) -> None:
    c = monta(tmp_path, [linea(T - 600)], servicios=4, plazo_servicio_segundos=10)
    soltar, leidos = threading.Event(), []
    original = Fichero.lee

    def lee(self: Fichero, desde: int, hasta: int) -> Iterator[dict[str, Any]]:
        hilo = threading.current_thread().name
        leidos.append(hilo)
        if len(leidos) == 1:
            soltar.wait(60)  # este servicio se atasca
        yield from original(self, desde, hasta)

    monkeypatch.setattr(Fichero, "lee", lee)
    object.__setattr__(c.cfg, "plazo_servicio_segundos", 1)
    c.trabajadores = 2
    antes = time.monotonic()
    assert c.ciclo(T) == 1
    assert time.monotonic() - antes < 20
    assert all(h.startswith("centinela") for h in leidos) and len(leidos) == 4
    assert [bool(c.bd.ultima_ventana(f"web{i}")) for i in range(4)].count(True) == 3
    # sigue atascado: no se lanza otra vez, y los demás siguen
    c._espera.clear()
    assert c.ciclo(T + 600) == 1 and len(leidos) == 7
    soltar.set()
    c.detiene()


def test_historico_por_rangos_y_vuelta_a_ventanas(tmp_path: Path, monkeypatch: Any) -> None:
    lineas = [linea(T - 86_400 + k * 600, "/login", 503 if k % 2 else 200, 10) for k in range(144)]
    lineas += [linea(T - 600, n=5, accion_waf="block")]
    c = monta(tmp_path, lineas)
    s = c.cfg.servicios["web0"]
    lecturas: list[int] = []
    original = Fichero.lee_rango

    def cuenta(self: Fichero, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        lecturas.append(hasta - desde)
        yield from original(self, desde, hasta, paso)

    monkeypatch.setattr(Fichero, "lee_rango", cuenta)
    assert c.carga_historico(s, 1, T) == 144
    assert lecturas == [6 * 3600] * 4
    assert c.bd.origen("web0", T - 86_400, T) == (1440, 720, 5)
    por_rangos = [tuple(f) for f in c.bd.bd.execute("SELECT * FROM trafico ORDER BY 1,2,3,4,5,6,7")]

    def falla(self: Fichero, desde: int, hasta: int, paso: int) -> Iterator[tuple[int, dict[str, Any]]]:
        if paso:
            raise FuenteError("la consulta no admite rangos")
        yield from original(self, desde, hasta, paso)

    otro = tmp_path / "b"
    otro.mkdir()
    d = monta(otro, lineas)
    monkeypatch.setattr(Fichero, "lee_rango", falla)
    assert d.carga_historico(d.cfg.servicios["web0"], 1, T) == 144
    assert [tuple(f) for f in d.bd.bd.execute("SELECT * FROM trafico ORDER BY 1,2,3,4,5,6,7")] == por_rangos


def test_el_origen_que_falla_se_dice_pero_no_alerta(tmp_path: Path) -> None:
    c = monta(tmp_path, [*[linea(T - 7_200 + k * 600, n=200) for k in range(6)], linea(T - 600, estado=503, n=300)])
    s = c.cfg.servicios["web0"]
    c.carga_historico(s, 1, T)
    assert "100 %" not in c.origen_caido(s, T - 3_600) and "5xx" in c.origen_caido(s, T)


def test_campos_que_faltan(tmp_path: Path) -> None:
    c = monta(tmp_path, [{"tiempo": T, "method": "GET", "ruta": "/", "estado": 200}])
    s = c.cfg.servicios["web0"]
    try:
        c.lee_ventana(s, T)
    except Exception as e:
        assert "metodo (se busca en «metodo», falta en el 100 %)" in str(e)
    else:
        raise AssertionError("debía fallar")
