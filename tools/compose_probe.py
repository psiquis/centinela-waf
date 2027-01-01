"""What the "compose" job of CI asks the server once Compose has started it. It runs inside the container, with
the interpreter of the image and nothing else, because the port of the server is not published:

    docker compose --profile soc exec -T server python - < tools/compose_probe.py

It waits for ``/api/health`` to say that the watcher runs and every service is read, and then asks for the
console. The name is the one the proxy would send (``--name`` of the server); another base address and name can
be given as arguments, to try it against a server started by hand.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

DEADLINE = 120


def ask(base: str, path: str, name: str) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # always on this machine
    request = urllib.request.Request(base + path, headers={"Host": name})  # noqa: S310  (the address is ours)
    with opener.open(request, timeout=10) as r:
        return bytes(r.read())


def main(base: str = "http://127.0.0.1:8765", name: str = "soc.example.com") -> None:
    end, health, why = time.monotonic() + DEADLINE, dict[str, object](), "no answer"
    while True:
        try:
            health = json.loads(ask(base, "/api/health", name))
            if health.get("ok") is True and health.get("watcher") is True and not health.get("services_with_error"):
                break
            why = json.dumps(health)
        except urllib.error.HTTPError as e:  # 503 while the first history loads
            why = f"{e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
        except (OSError, ValueError) as e:
            why = str(e)
        if time.monotonic() > end:
            raise SystemExit(f"/api/health is not well after {DEADLINE} s: {why}")
        time.sleep(1)
    page = ask(base, "/", name).decode()
    if "<!DOCTYPE html>" not in page or "<script" not in page or "does not include the page yet" in page:
        raise SystemExit("the image does not serve the console")
    if "__STYLE__" in page or "__MESSAGES__" in page:
        raise SystemExit("the console is served without its style or its texts")
    print(f"health: {json.dumps(health)}\nconsole: {len(page)} characters")


if __name__ == "__main__":
    main(*sys.argv[1:3])
