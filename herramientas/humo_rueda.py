"""Prueba de humo de una instalación limpia de la rueda: arranca la demo del servidor SOC y la consulta.

    python herramientas/humo_rueda.py          # con el intérprete del entorno donde se ha instalado la rueda

Falla si la rueda no trae la página (se serviría el texto de relleno) o si ``/api/salud`` no responde bien.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

PLAZO = 60


def puerto_libre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pide(url: str) -> bytes:
    abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # siempre en este equipo
    with abridor.open(url, timeout=10) as r:
        return bytes(r.read())


def main() -> None:
    base = f"http://127.0.0.1:{puerto_libre()}"
    orden = [sys.executable, "-m", "centinela", "servidor", "--demo", "--escucha", base.removeprefix("http://")]
    servidor = subprocess.Popen(orden, stdout=subprocess.DEVNULL)  # noqa: S603
    try:
        fin = time.monotonic() + PLAZO
        while True:
            try:
                salud = json.loads(pide(base + "/api/salud"))
                break
            except (OSError, urllib.error.URLError):
                if servidor.poll() is not None or time.monotonic() > fin:
                    raise SystemExit("el servidor no responde en /api/salud") from None
                time.sleep(0.5)
        if salud["vigia"] is not True:
            raise SystemExit(f"el vigía no está en marcha: {salud}")
        pagina = pide(base + "/").decode()
        if "no trae todavía la página" in pagina or "<script" not in pagina:
            raise SystemExit("la rueda no incluye soc.html: se sirve el texto de relleno")
        print(f"correcto: salud {salud}, página de {len(pagina)} caracteres")
    finally:
        servidor.terminate()
        servidor.wait(timeout=30)


if __name__ == "__main__":
    main()
