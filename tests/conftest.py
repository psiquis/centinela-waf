from __future__ import annotations

import json
import sqlite3
import sys
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from centinela import almacen, servicio
from centinela.evaluacion import tabla
from centinela.modelo import Trafico
from centinela.simulador import semana

FIN = 1_800_000_000 // 86_400 * 86_400 + 12 * 3_600


@pytest.fixture(autouse=True)
def _cierra_lo_que_abre_la_prueba(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Las conexiones que abre la propia prueba se cierran al acabar. Las que abra el programa y no
    cierre siguen saliendo como ResourceWarning, que aquí es un error."""
    abiertas: list[almacen.Almacen] = []
    original = almacen.Almacen.__init__
    propios = {str(Path(m.__file__)) for m in (almacen, servicio) if m.__file__}

    def apunta(self: almacen.Almacen, *a: Any, **k: Any) -> None:
        original(self, *a, **k)
        marco = sys._getframe(1)
        while marco.f_back and marco.f_code.co_filename in propios:  # Centinela(...) abre la suya
            marco = marco.f_back
        if Path(marco.f_code.co_filename).parent == Path(__file__).parent:
            abiertas.append(self)

    monkeypatch.setattr(almacen.Almacen, "__init__", apunta)
    yield
    for bd in abiertas:
        try:
            bd.cierra()
        except sqlite3.ProgrammingError:  # la abrió otro hilo
            pass


@pytest.fixture(scope="session")
def historico() -> list[tuple[int, dict[str, Any]]]:
    return semana(11, FIN, por_ventana=60)


@pytest.fixture(scope="session")
def base(historico: Any) -> Trafico:
    return tabla([e for _, e in historico]).agrega()


class Servidor:
    """Servidor HTTP de verdad: los conectores se prueban con sockets, no con funciones falsas."""

    def __init__(self) -> None:
        self.peticiones: list[dict[str, Any]] = []
        self.responde: Callable[[dict[str, Any]], tuple[int, Any]] = lambda _: (200, {})
        yo = self

        class H(BaseHTTPRequestHandler):
            def _todo(self) -> None:
                cuerpo = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                p = {"metodo": self.command, "ruta": self.path, "cab": dict(self.headers), "cuerpo": cuerpo}
                if "json" in (self.headers.get("Content-Type") or ""):
                    p["json"] = json.loads(cuerpo)
                yo.peticiones.append(p)
                codigo, r = yo.responde(p)
                datos = r if isinstance(r, bytes) else json.dumps(r).encode()
                self.send_response(codigo)
                if codigo == 302:
                    self.send_header("Location", "/otra")
                self.send_header("Content-Length", str(len(datos)))
                self.end_headers()
                self.wfile.write(datos)

            do_GET = do_POST = do_DELETE = _todo

            def log_message(self, *a: Any) -> None: ...

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def servidor() -> Iterator[Servidor]:
    s = Servidor()
    yield s
    s.http.shutdown()
    s.http.server_close()
