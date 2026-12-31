"""The demo SOC server with a review panel, for soc_walkthrough.py. What is outside it is imitated in fake_apis.py."""

from __future__ import annotations

import json
import secrets
import signal
import tempfile
import threading
from pathlib import Path

from fake_apis import MODELS, start

from oaw.auth import Auth
from oaw.server import Soc, prepare_demo
from oaw.store import Store


def main() -> None:
    url = start()
    with tempfile.TemporaryDirectory() as folder:
        path, account, keys = prepare_demo(Path(folder))
        agents = "".join(
            f'{role} = {{ connection = "{name}", model = "{MODELS[i]}" }}\n'
            for i, (role, name) in enumerate(
                (("traffic", "one"), ("advocate", "two"), ("rule", "one"), ("writer", "two"))
            )
        )
        connections = "".join(
            f'[models.{x}]\nprovider = "openai_compatible"\nurl = "{url}/v1"\n\n' for x in ("one", "two")
        )
        path.write_text(f"{path.read_text(encoding='utf-8')}\n{connections}[agents]\n{agents}", encoding="utf-8")
        db = Store(Path(folder) / "oaw.db")
        keys["marc"] = secrets.token_urlsafe(15)
        Auth(db).add_user("marc", keys["marc"], "analyst", ["acme", "globex"])
        db.close()
        soc = Soc(path, ("127.0.0.1", 0), account=account)
        soc.start_up()
        print(
            json.dumps({"url": f"http://127.0.0.1:{soc.http.server_address[1]}", "keys": keys, "fake": url}), flush=True
        )
        halt = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: halt.set())
        while not halt.wait(1):
            pass
        soc.halt()


if __name__ == "__main__":
    main()
