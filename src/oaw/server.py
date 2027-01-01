"""The SOC mode server: HTTP, TLS, what is required of each request and the start-up.

What can be asked for is in ``api``; the background work, in ``watcher``.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import ssl
import tempfile
import threading
from collections.abc import Iterator, Sequence
from importlib import resources
from pathlib import Path
from typing import Any

from oaw import web
from oaw.api import Api, ApiRequest, ApiResponse, ip_of
from oaw.auth import Auth
from oaw.config import load, read_secrets
from oaw.errors import ConfigError
from oaw.inventory import Inventory, write_secret
from oaw.messages import error_body, msg
from oaw.pages import page
from oaw.watcher import LiveConfig, Watcher

log = logging.getLogger("oaw")

COOKIE = "oaw_soc"
ALL = ("0.0.0.0", "::")  # noqa: S104 - only to recognize them
HOSTNAME = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?)(:\d{1,5})?")
MARKER = (
    '<!doctype html><html lang="en"><meta charset="utf-8"><title>Open Autonomous WAF SOC</title>'
    '<style nonce="NONCE">body{font-family:system-ui,sans-serif;margin:2rem}</style>'
    "<h1>Open Autonomous WAF SOC</h1><p>The API is running. This installation does not include the page yet.</p></html>"
)


def _listen_address(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    if not sep or not host or not port.isdigit() or int(port) > 65_535:
        raise ConfigError("--listen: use address:port, for example 127.0.0.1:8765")
    return host, int(port)


def _is_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_startup(host: str, cert: str | None, key: str | None, names: Sequence[str], proxy: bool) -> None:
    """Outside this machine, passwords do not travel unencrypted."""
    if bool(cert) != bool(key):
        raise ConfigError("--cert and --key go together")
    if not _is_local(host) and not cert and not proxy:
        raise ConfigError(
            f"{host} is not a local address: without TLS, passwords and sessions would travel in clear text. "
            "Use --cert and --key, or --behind-proxy if a reverse proxy does the TLS."
        )
    if host in ALL and not names:
        raise ConfigError("when listening on all addresses, say with --name how it will be reached")
    for n in names:
        if not HOSTNAME.fullmatch(n.lower()):
            raise ConfigError("--name: give only the name, or name:port")


def _allowed(host: str, port: int, names: Sequence[str]) -> frozenset[str]:
    host_names = ["127.0.0.1", "localhost", "[::1]"]
    if host not in ALL:
        host_names.append(f"[{host}]" if ":" in host else host)
    out = {f"{n}:{port}" for n in host_names}
    for n in (x.lower() for x in names):
        # with the default port the browser does not send it
        out |= {n, f"{n}:{port}"}
    return frozenset(out)


def _page() -> str:
    return page("soc") if resources.files("oaw").joinpath("soc.html").is_file() else MARKER


class Handler(web.Handler):
    server: Server

    def dispatch(self, method: str, url_path: str, query: str, body: bytes) -> None:
        if url_path == "/" and method == "GET":
            return self._send_page(self.server.page)
        api = self.server.api
        with api.live_cfg.borrow() as db:
            ip = ip_of(self.headers.get_all("X-Forwarded-For") or [], self.client_address[0], self.server.proxy)
            background = self.headers.get("X-OAW-Background") == "1"
            cookie, bearer = self._cookie(COOKIE), self._bearer()
            p = ApiRequest(db, ip, token=cookie, bearer=bearer, background=background, language=self._language())
            db.via_token = ""
            try:
                self._respond(self._answer(p, method, url_path, query, body))
            finally:
                db.via_token = ""  # the connection goes back to be lent to another request

    def _answer(self, p: ApiRequest, method: str, url_path: str, query: str, body: bytes) -> ApiResponse:
        api = self.server.api
        if p.token and p.bearer:  # which of the two would be acting? Nobody has to guess: neither
            return ApiResponse(error_body(msg("two_credentials")), 400)
        try:
            response = self._changed(p, url_path, body) if method != "GET" else None
        except Exception as e:
            response = api.error(e)
        return response or api.dispatch(method, url_path, query, p)

    def _bearer(self) -> str:
        """The API token of the request, or "". Any other scheme is not for us: a proxy in front may be using it."""
        values = self.headers.get_all("Authorization") or []
        scheme, _, value = (values[0] if len(values) == 1 else "").partition(" ")
        return value.strip()[:300] if scheme.lower() == "bearer" and value.strip() else ""

    def _changed(self, p: ApiRequest, url_path: str, body: bytes) -> ApiResponse | None:
        """What is required of every request that changes something. None if it complies and we go on."""
        api = self.server.api
        path = api.find(self.command, url_path)
        if (path is None or path[0].permission != "public") and not api.user_of(p):
            return ApiResponse(error_body(msg("login_required")), 401)
        # the own header forces a preflight request that another site cannot pass. A request that has proved an API
        # token does not need it: a browser sends no token by itself as it does a cookie, and Authorization
        # forces the same preflight
        if not p.checked and self.headers.get("X-OAW") != "1":
            return ApiResponse(error_body(msg("header_missing")), 403)
        if self.command != "POST":
            return ApiResponse(error_body(msg("method_not_allowed")), 405)
        if self.headers.get_content_type() != "application/json":
            return ApiResponse(error_body(msg("json_expected")), 415)
        data = web.read_json(body)
        if data is None:
            return ApiResponse(error_body(msg("unreadable_request_object")), 400)
        p.body = data
        return None

    def _respond(self, r: ApiResponse) -> None:
        hdr = dict(r.headers)
        if r.cookie is not None:
            cookie = f"{COOKIE}={r.cookie}; HttpOnly; SameSite=Strict; Path=/"
            cookie += "; Secure" if self.server.safe else ""
            hdr["Set-Cookie"] = cookie + ("" if r.cookie else "; Max-Age=0")
        if r.kind == "application/json":
            self._send(r.status_code, json.dumps(r.data, ensure_ascii=False), hdr=hdr)
        else:
            self._send(r.status_code, str(r.data), r.kind, hdr)


class Server(web.Server):
    def __init__(
        self,
        address: tuple[str, int],
        api: Api,
        *,
        names: Sequence[str] = (),
        proxy: bool = False,
        tls: ssl.SSLContext | None = None,
    ):
        super().__init__(address, Handler)
        self.api, self.proxy, self.tls = api, proxy, tls
        self.safe = proxy or tls is not None
        if proxy:  # every connection comes from the proxy
            self.per_address = 0
        self.allowed = _allowed(address[0], self.server_address[1], names)
        self.page = _page()

    def finish_request(self, request: Any, client_address: Any) -> None:
        if self.tls is None:
            return super().finish_request(request, client_address)
        # the TLS handshake happens in the request thread: a slow client does not stop the others
        request.settimeout(Handler.timeout)
        self.deadline(request.fileno(), web.REQUEST_DEADLINE)
        with self.tls.wrap_socket(request, server_side=True) as tls_socket:
            super().finish_request(tls_socket, client_address)


def _context(cert: str, key: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(cert, key)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot load the certificate or its key: {e}") from e
    return context


class Soc:
    """The server, its watcher and, in the demo, the simulated account."""

    def __init__(
        self,
        path: Path,
        address: tuple[str, int],
        *,
        names: Sequence[str] = (),
        proxy: bool = False,
        tls: ssl.SSLContext | None = None,
        account: Any = None,
    ):
        base = load(path, read_secrets(path))
        if not base.soc:
            raise ConfigError('the server is for SOC mode: set mode = "soc" in the configuration')
        self.account = account
        configuration = LiveConfig(path, base)
        configuration.open_one().close()  # creates or migrates the database before serving anyone
        self.watcher = Watcher(configuration, until_demo=account.attack if account else None)
        self.api = Api(configuration, self.watcher, demo_url=account.url if account else "")
        try:
            self.http = Server(address, self.api, names=names, proxy=proxy, tls=tls)
        except OSError as e:
            raise ConfigError(f"cannot listen on {address[0]}:{address[1]}: {e.strerror}") from e
        self._thread = threading.Thread(target=self.http.serve_forever, name="web", daemon=True)

    def start_up(self) -> None:
        self.watcher.start_up()
        self._thread.start()

    def halt(self) -> None:
        self.http.stopping = True
        if self._thread.is_alive():
            self.http.shutdown()
            self._thread.join(30)
        self.api.wait_for_decisions()
        self.http.server_close()
        self.watcher.halt()
        self.api.live_cfg.close()
        if self.account:
            self.account.close()


def prepare_demo(folder: Path, **account: Any) -> tuple[Path, Any, dict[str, str]]:
    """Two tenants on the simulated account. Returns the configuration, the account and the generated passwords."""
    from oaw.demo_account import TOKEN, DemoAccount
    from oaw.simulator import PATHS, SENSITIVE

    c = DemoAccount(spare_domain=True, **account)
    path = folder / "oaw.toml"
    path.write_text(
        f'mode = "soc"\ndatabase = {json.dumps(str(folder / "oaw.db"))}\n\n[cloudflare]\n'
        f'url = "{c.url}"\nsecret_env = "OAW_SECRET_DEMO_GLOBAL"\nallow_apply = true\n'
        '\n[network]\nallowed = ["127.0.0.1"]\n',  # the simulated account is local
        encoding="utf-8",
    )
    base = load(path, {})
    configuration = LiveConfig(path, base)
    db = configuration.open_one()
    try:
        inv = Inventory(db)
        inv.add_tenant("acme", "ACME", contact="soc@acme.example")
        inv.add_tenant("globex", "Globex", contact="soc@globex.example")
        for tenant in ("acme", "globex"):
            name = inv.add_connection(tenant, "cf", "cloudflare", {"url": c.url, "pause": 0})
            write_secret(configuration.secrets_file, name, TOKEN)
        common = {"connection": "cf", "paths": PATHS, "sensitive_paths": SENSITIVE}
        inv.add_service("acme", "shop", {
            **common, "domain": "shop.example", "waf": "cloudflare", "zone": "a" * 32,
            "waf_options": {"action": "log"}, "allow_apply": True, "target": {"zone_name": "shop.example"},
        })  # fmt: skip
        without_ja4 = ["asn", "ua", "method", "path"]
        inv.add_service("acme", "customers", {
            **common, "domain": "customers.example", "waf": "cloudflare", "zone": "c" * 32, "conditions": without_ja4,
            "waf_options": {"action": "managed_challenge"},  # no log mode on that plan
            "target": {"zone_name": "customers.example"},
        })  # fmt: skip
        inv.add_service("globex", "blog", {
            **common, "domain": "blog.example", "waf": "cloudflare", "zone": "b" * 32, "source": {"with_ja4": False},
            "waf_options": {"action": "managed_challenge"},  # no log mode on that plan
            "target": {"zone_name": "blog.example"},
        })  # fmt: skip
        keys = {n: secrets.token_urlsafe(15) for n in ("admin", "ana", "lucia")}
        auth = Auth(db)
        auth.add_user("admin", keys["admin"], "admin")
        auth.add_user("ana", keys["ana"], "analyst", ["acme"])
        auth.add_user("lucia", keys["lucia"], "read-only", ["globex"])
    finally:
        db.close()
    return path, c, keys


def public_address(host: str, port: int, names: Sequence[str], *, tls: bool, proxy: bool, public_url: str = "") -> str:
    """Where people reach the console, as far as can be known from here. Behind a proxy it is the proxy who listens:
    with TLS, and on its default port unless the name says another."""
    if public_url:
        return f"{public_url}/"
    if not names:  # with a proxy too: its name is not known, and this is where it has to forward to
        return f"{'https' if tls else 'http'}://{f'[{host}]' if ':' in host else host}:{port}/"
    name = names[0]
    has_port = ":" in name.rpartition("]")[2]
    if not has_port and not proxy and port != (443 if tls else 80):
        name = f"{name}:{port}"
    return f"{'https' if tls or proxy else 'http'}://{name}/"


def _announce(url: str, keys: dict[str, str]) -> None:
    print(f"\nOpen Autonomous WAF SOC{' (demo, simulated data)' if keys else ''}:\n\n  {url}\n", flush=True)
    role_names = {"admin": "administrator", "ana": "acme analyst", "lucia": "globex read-only"}
    for name, key in keys.items():
        print(f"  {name:6} {key}   ({role_names[name]})")
    if keys:
        print("\nThe passwords are only shown now. The first history load takes a few seconds.")
    print("\nCtrl+C to stop.\n", flush=True)


@contextlib.contextmanager
def _quiet_demo(demo: bool) -> Iterator[None]:
    """The demo prints the passwords and then loads its history: that progress would push them off the screen.
    Only warnings are logged; with ``-v`` everything is."""
    before = log.level
    if demo and log.getEffectiveLevel() == logging.INFO:
        log.setLevel(logging.WARNING)
    try:
        yield
    finally:
        log.setLevel(before)


def _wait_end() -> None:
    halt = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: halt.set())
    # with a timeout: a wait without one may not wake up when another thread gets the signal
    while not halt.wait(1):
        pass


def serve(
    path: Path,
    listen: str,
    *,
    cert: str | None = None,
    key: str | None = None,
    names: Sequence[str] = (),
    behind_proxy: bool = False,
    demo: bool = False,
) -> int:
    host, port = _listen_address(listen)
    check_startup(host, cert, key, names, behind_proxy)
    tls = _context(cert, key) if cert and key else None
    with _quiet_demo(demo), tempfile.TemporaryDirectory() as d:
        account = None
        keys: dict[str, str] = {}
        if demo:
            path, account, keys = prepare_demo(Path(d))
            # the Docker image sets it, and it would take the server away from the database the demo has just filled
            os.environ.pop("OAW_DATABASE", None)
        try:
            soc = Soc(path, (host, port), names=names, proxy=behind_proxy, tls=tls, account=account)
        except BaseException:
            if account:
                account.close()
            raise
        url = public_address(host, soc.http.server_address[1], names, tls=tls is not None, proxy=behind_proxy,
                             public_url=soc.api.live_cfg.base.public_url)  # fmt: skip
        _announce(url, keys)
        soc.start_up()
        try:
            _wait_end()
        finally:
            soc.halt()
    log.info("orderly shutdown")
    return 0
