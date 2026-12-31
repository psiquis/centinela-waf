"""Smoke test of a clean installation of the wheel: it starts the SOC server demo and queries it.

    python tools/wheel_smoke.py          # with the interpreter of the environment where the wheel is installed

It fails if the wheel does not carry the page (the placeholder would be served) or if ``/api/health`` does not
answer well.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEADLINE = 60


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def ask(url: str) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # always on this machine
    with opener.open(url, timeout=10) as r:
        return bytes(r.read())


def main() -> None:
    base = f"http://127.0.0.1:{free_port()}"
    order = [sys.executable, "-m", "oaw", "server", "--demo", "--listen", base.removeprefix("http://")]
    server = subprocess.Popen(order, stdout=subprocess.DEVNULL)  # noqa: S603
    try:
        end = time.monotonic() + DEADLINE
        while True:
            try:
                health = json.loads(ask(base + "/api/health"))
                break
            except (OSError, urllib.error.URLError):
                if server.poll() is not None or time.monotonic() > end:
                    raise SystemExit("the server does not answer on /api/health") from None
                time.sleep(0.5)
        if health["watcher"] is not True:
            raise SystemExit(f"the watcher is not running: {health}")
        page = ask(base + "/").decode()
        if "does not include the page yet" in page or "<script" not in page:
            raise SystemExit("the wheel does not include soc.html: the placeholder is served")
        if "__STYLE__" in page or "--action:" not in page:
            raise SystemExit("the wheel does not include the style of the page")
        if "__MESSAGES__" in page or "Cambiar mi contraseña" not in page:
            raise SystemExit("the wheel does not include the texts of the page")
        print(f"OK: health {health}, page of {len(page)} characters")
    finally:
        server.terminate()
        server.wait(timeout=30)


if __name__ == "__main__":
    main()
