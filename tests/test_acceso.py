from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Any

import pytest

from centinela import acceso as modulo
from centinela.acceso import Acceso, Usuario
from centinela.almacen import Almacen
from centinela.errores import CentinelaError, ConfigError, NoExisteError
from centinela.inventario import Inventario

CLAVE = "una clave bien larga"
T = 1_800_000_000


@pytest.fixture
def bd(tmp_path: Path) -> Almacen:
    a = Almacen(tmp_path / "s.db")
    inv = Inventario(a)
    inv.alta_cliente("acme", "ACME")
    inv.alta_cliente("globex", "Globex")
    return a


@pytest.fixture
def acceso(bd: Almacen) -> Acceso:
    x = Acceso(bd)
    x.alta_usuario("ana", CLAVE, "analista", ["acme"])
    return x


def test_clave_corta_y_datos_no_validos(acceso: Acceso) -> None:
    with pytest.raises(ConfigError, match="12"):
        acceso.alta_usuario("luis", "a" * 11, "lectura")
    with pytest.raises(ConfigError, match="12"):
        acceso.cambia_clave("ana", "corta")
    with pytest.raises(ConfigError, match="rol"):
        acceso.alta_usuario("luis", CLAVE, "root")
    with pytest.raises(ConfigError, match="no existe el cliente"):
        acceso.alta_usuario("luis", CLAVE, "analista", ["nadie"])
    with pytest.raises(ConfigError, match="lista"):
        acceso.alta_usuario("luis", CLAVE, "analista", "acme")
    for nombre in ("centinela", "Luis", "", "a b"):
        with pytest.raises(ConfigError, match="nombre"):
            acceso.alta_usuario(nombre, CLAVE, "admin")
    with pytest.raises(CentinelaError, match="ya existe"):
        acceso.alta_usuario("ana", CLAVE, "admin")
    with pytest.raises(NoExisteError):
        acceso.cambia_clave("nadie", CLAVE)
    jefa = acceso.alta_usuario("jefa", CLAVE, "admin", ["acme"])  # los que atiende
    assert jefa.clientes_visibles() is None and jefa.atiende("acme") and not jefa.atiende("globex")


def test_formato_y_token_no_se_guarda_en_claro(acceso: Acceso, tmp_path: Path) -> None:
    token = acceso.entra("ana", CLAVE, T)
    assert token and len(token) >= 40
    clave = acceso.bd.bd.execute("SELECT clave FROM usuarios").fetchone()[0]
    assert clave.startswith("scrypt$131072$8$1$") and len(clave.split("$")) == 6
    assert (
        acceso.bd.bd.execute("SELECT huella FROM sesiones").fetchone()[0] == hashlib.sha256(token.encode()).hexdigest()
    )
    crudo = b"".join(f.read_bytes() for f in tmp_path.glob("s.db*"))
    assert token.encode() not in crudo and CLAVE.encode() not in crudo


def test_sesion_caduca_a_las_12_horas(acceso: Acceso) -> None:
    token = acceso.entra("ana", CLAVE, T)
    assert token
    assert acceso.sesion(token, T + 12 * 3600 - 1) == Usuario("ana", "analista", ("acme",))
    assert acceso.sesion(token, T + 12 * 3600) is None
    assert acceso.sesion("otro", T) is None
    acceso.limpia(T + 12 * 3600)
    assert acceso.bd.bd.execute("SELECT count(*) FROM sesiones").fetchone()[0] == 0


def test_salir_cambiar_clave_y_baja_cierran_sesion(acceso: Acceso) -> None:
    uno, dos = acceso.entra("ana", CLAVE, T), acceso.entra("ana", CLAVE, T)
    assert uno and dos and uno != dos
    acceso.sale(uno)
    assert acceso.sesion(uno, T) is None and acceso.sesion(dos, T)
    acceso.cambia_clave("ana", "otra clave distinta")
    assert acceso.sesion(dos, T) is None
    assert acceso.entra("ana", CLAVE, T) is None
    tres = acceso.entra("ana", "otra clave distinta", T)
    assert tres
    acceso.desactiva("ana")
    assert acceso.sesion(tres, T) is None and acceso.entra("ana", "otra clave distinta", T) is None
    assert not acceso.usuario("ana").activo


def test_bloqueo_tras_cinco_fallos(acceso: Acceso) -> None:
    for _ in range(4):
        assert acceso.entra("ana", "mala mala mala", T) is None
    assert acceso.entra("ana", CLAVE, T)  # al acertar se reinicia la cuenta
    for _ in range(5):
        assert acceso.entra("ana", "mala mala mala", T) is None
    assert acceso.entra("ana", CLAVE, T + 15 * 60 - 1) is None
    assert acceso.entra("ana", CLAVE, T + 15 * 60)


def test_cambiar_la_clave_levanta_el_bloqueo(acceso: Acceso) -> None:
    for _ in range(5):
        acceso.entra("ana", "mala mala mala", T)
    acceso.cambia_clave("ana", "otra clave distinta")
    assert acceso.entra("ana", "otra clave distinta", T)


def test_intentos_a_la_vez_no_pasan_del_limite(acceso: Acceso, tmp_path: Path, monkeypatch: Any) -> None:
    comprobadas: list[str] = []
    original = modulo._coincide

    def cuenta(clave: str, guardada: str) -> bool:
        if guardada != modulo._RELLENO:
            comprobadas.append(clave)
        return original(clave, guardada)

    monkeypatch.setattr(modulo, "_coincide", cuenta)

    def prueba() -> None:
        a = Almacen(tmp_path / "s.db")
        Acceso(a).entra("ana", "mala mala mala", T)
        a.cierra()

    hilos = [threading.Thread(target=prueba) for _ in range(12)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    assert len(comprobadas) == 5


def test_usuario_inexistente_hace_el_mismo_calculo(acceso: Acceso, monkeypatch: Any) -> None:
    llamadas: list[tuple[int, int, int]] = []
    original = modulo._scrypt

    def cuenta(clave: str, sal: bytes, n: int, r: int, p: int) -> bytes:
        llamadas.append((n, r, p))
        return original(clave, sal, n, r, p)

    monkeypatch.setattr(modulo, "_scrypt", cuenta)
    acceso.alta_usuario("baja", CLAVE, "lectura")
    acceso.desactiva("baja")
    for _ in range(5):
        acceso.entra("ana", "mala mala mala", T)
    for nombre in ("ana", "nadie", "Nombre Imposible\ud800", "baja"):  # bloqueada, inexistente, rara y de baja
        llamadas.clear()
        assert acceso.entra(nombre, CLAVE, T) is None
        assert llamadas == [(2**17, 8, 1)]


def test_entradas_raras(acceso: Acceso) -> None:
    assert acceso.entra("ana", "\ud800" * 20, T) is None
    assert acceso.entra("ana", "a" * 100_000, T) is None
    assert acceso.sesion("\ud800", T) is None


@pytest.mark.parametrize(("rol", "ver", "decidir", "ajeno", "administrar"), [
    ("admin", True, True, True, True), ("analista", True, True, False, False), ("lectura", True, False, False, False),
])  # fmt: skip
def test_permisos(rol: str, ver: bool, decidir: bool, ajeno: bool, administrar: bool) -> None:
    u = Usuario("u", rol, ("acme",))
    assert u.puede("ver", "acme") is ver and u.puede("decidir", "acme") is decidir
    assert u.puede("ver", "globex") is ajeno and u.puede("administrar") is administrar
    assert u.clientes_visibles() == (None if rol == "admin" else ("acme",))
    de_baja = Usuario("u", rol, ("acme",), activo=False)
    assert not de_baja.puede("ver", "acme") and de_baja.clientes_visibles() == ()
    with pytest.raises(ValueError, match="desconocida"):
        u.puede("borrar", "acme")


def test_cambia_usuario(acceso: Acceso) -> None:
    token = acceso.entra("ana", CLAVE, T)
    assert token
    acceso.cambia_usuario("ana", rol="lectura", clientes=["globex"])
    assert acceso.sesion(token, T) == Usuario("ana", "lectura", ("globex",))  # vale desde ya
    with pytest.raises(ConfigError, match="rol"):
        acceso.cambia_usuario("ana", rol="otro")
    acceso.desactiva("ana")
    acceso.cambia_usuario("ana", activo=True)
    assert acceso.sesion(token, T) is None and acceso.entra("ana", CLAVE, T)
    assert [u.nombre for u in acceso.usuarios()] == ["ana"]
