"""Minimal HTTP client on top of the standard library.

It does not follow redirects (they would take the credential to another server), always validates the
certificate and never writes headers or bodies into errors. It never connects to link-local addresses
or to cloud metadata and, if given a ``Network``, not to internal addresses that are not allowed
either. It does not use the environment proxies unless asked to.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from oaw.errors import ConfigError, ExternalServiceError
from oaw.messages import msg

log = logging.getLogger("oaw")

RETRYABLE = {429, 502, 503, 504}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_RESPONSE = 64 * 2**20  # a whole JSON response
MAX_LINE = 4 * 2**20
MAX_STREAM = 4 * 2**30  # a response read line by line, added up
# names and addresses of the cloud metadata services, besides all of link-local
_METADATA_NAMES = {"metadata", "metadata.google.internal"}
_METADATA = {ipaddress.ip_address(x) for x in ("fd00:ec2::254", "100.100.100.200", "192.0.0.192", "168.63.129.16")}
_env_proxy = False


def configure_proxy(use: bool) -> None:
    """Decided by the configuration (``[network] use_proxy``); by default none is used."""
    global _env_proxy
    _env_proxy = use


def _uses_proxy() -> bool:
    return _env_proxy or os.environ.get("OAW_USE_PROXY") == "1"


@dataclass(frozen=True)
class Network:
    """Internal destinations that addresses entered by a web user may connect to."""

    allowed: tuple[str, ...] = ()  # names, addresses or networks in CIDR notation

    def supports(self, host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        for x in self.allowed:
            if x.lower() == host.lower():
                return True
            try:
                if ip in ipaddress.ip_network(x, strict=False):
                    return True
            except (ValueError, TypeError):
                continue
        return False


def _locked(host: str, reason: str) -> ExternalServiceError:
    public = msg("connection_not_allowed", host=host, reason=reason)
    return ExternalServiceError(f"destination not allowed: {host}, {reason}", public=public)


# IPv6 forms that carry an IPv4 address in their last 32 bits: NAT64, "IPv4-compatible" (::127.0.0.1) and
# "IPv4-translated" (::ffff:0:127.0.0.1)
_CARRY_IPV4 = tuple(ipaddress.IPv6Network(x) for x in ("64:ff9b::/96", "::/96", "::ffff:0:0:0/96"))


def _translated(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address inside this one, or the one a NAT64 or 6to4 gateway would take it to: that is what has to be
    judged."""
    if not isinstance(ip, ipaddress.IPv6Address) or ip.is_loopback or ip.is_unspecified:
        return None
    if any(ip in x for x in _CARRY_IPV4):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.sixtofour


def addresses(host: str, port: int, network: Network | None) -> list[tuple[Any, ...]]:
    """The addresses of the name that may be connected to. Fails if none is left."""
    if host.lower().rstrip(".") in _METADATA_NAMES:
        raise _locked(host, msg("address_is_cloud_metadata"))
    out = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(str(info[4][0]).partition("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or _translated(ip) or ip
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip in _METADATA:
            raise _locked(host, msg("address_is_link_local"))
        public = ip.is_global and not getattr(ip, "is_site_local", False)  # fec0::/10, which Python takes as public
        if network is None or public or network.supports(host, ip):
            out.append(info)
    if not out:
        reason = msg("address_is_internal")
        raise _locked(host, reason)
    return out


def check_destination(url: str, network: Network | None) -> None:
    """To warn when saving. What counts is the check on connecting: the name may change."""
    p = urlsplit(url)
    try:
        addresses(p.hostname or "", p.port or (443 if p.scheme == "https" else 80), network)
    except OSError:
        pass  # does not resolve yet: we will see when connecting


def _connect(host: str, port: int, wait: float, network: Network | None) -> socket.socket:
    """Connects to the address that was checked, without resolving the name again."""
    latest: OSError = OSError(f"{host} has no addresses")
    for family, kind, proto, _, destination in addresses(host, port, network):
        s = socket.socket(family, kind, proto)
        try:
            s.settimeout(wait)
            s.connect(destination)
            return s
        except OSError as e:
            s.close()
            latest = e
    raise latest


class _Connection(http.client.HTTPConnection):
    def __init__(self, *a: Any, network: Network | None = None, **k: Any):
        super().__init__(*a, **k)
        self.network = network

    def connect(self) -> None:
        self.sock = _connect(self.host, self.port, self.timeout or 60, self.network)


class _TlsConnection(http.client.HTTPSConnection):
    def __init__(self, *a: Any, context: ssl.SSLContext, network: Network | None = None, **k: Any):
        super().__init__(*a, context=context, **k)
        self.network, self.context = network, context

    def connect(self) -> None:
        s = _connect(self.host, self.port, self.timeout or 60, self.network)
        try:
            self.sock = self.context.wrap_socket(s, server_hostname=self.host)
        except BaseException:
            s.close()
            raise


class _Http(urllib.request.HTTPHandler):
    def __init__(self, network: Network | None):
        super().__init__()
        self.network = network

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(partial(_Connection, network=self.network), req)


class _Https(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, network: Network | None):
        super().__init__(context=context)
        self.context, self.network = context, network

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(partial(_TlsConnection, context=self.context, network=self.network), req)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def validate_url(url: str, allow_http: bool = False, *, query: bool = False) -> str:
    """``query`` allows "?...": Teams hooks and many webhooks carry their signature there."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        public = msg("url_not_valid")
        raise ConfigError(f"invalid URL: {p.scheme}://{p.hostname or ''}", public=public)
    if p.username or p.password:
        public = msg("url_has_credentials")
        raise ConfigError("do not put credentials in the URL, use environment variables", public=public)
    if "#" in url or ("?" in url and not query):
        public = msg("url_has_query")
        raise ConfigError(f"{p.hostname}: the URL cannot contain ? or #", public=public)
    if p.scheme == "http" and not allow_http and p.hostname not in LOCAL_HOSTS:
        public = msg("url_https_only", host=p.hostname)
        raise ConfigError(
            f"{p.hostname}: only https is accepted (or allow_http = true on a trusted network)", public=public
        )
    return url.rstrip("/")


def _one_line(text: object) -> str:
    """For the log: what comes from outside cannot write lines of its own."""
    return "".join(c if c.isprintable() else " " for c in str(text))[:300]


def _start_of(e: urllib.error.HTTPError) -> bytes:
    try:
        return e.read(4_096)
    except (OSError, ValueError, http.client.HTTPException):
        return b""


def _retry_after(e: urllib.error.HTTPError) -> float:
    """What the server asks us to wait, up to a minute. Only the form in seconds."""
    value = str(e.headers.get("Retry-After", "") if e.headers else "").strip()
    return float(min(int(value), 60)) if value.isascii() and value.isdigit() and len(value) < 6 else 0.0


class Client:
    def __init__(
        self,
        url: str,
        headers: Mapping[str, str] | Callable[[], Mapping[str, str]] | None = None,
        *,
        ca: str | None = None,
        allow_http: bool = False,
        wait: float = 60,
        attempts: int = 3,
        pause: float = 1.0,
        network: Network | None = None,
        name: str = "",
        rejection: str = "",
        rejection_code: str = "",
        sign: Callable[[str, str, bytes], Mapping[str, str]] | None = None,
        retry_body: Callable[[int, bytes], bool] | None = None,
        max_response: int = 0,
    ):
        """``name`` and ``rejection`` are for the messages: who is on the other side and what to say if it does not
        accept the credentials. ``sign`` gets method, address and body of each attempt and returns the headers that
        depend on them. ``retry_body`` says, from the start of an error answer, whether it is worth asking again.
        ``max_response``: bytes of a JSON answer, if it has to be less than usual."""
        self.url, self.max_response = validate_url(url, allow_http), max_response or MAX_RESPONSE
        self.sign, self.retry_body = sign, retry_body
        self.headers = headers or {}
        self.wait, self.attempts, self.pause = wait, max(1, attempts), pause
        self.network, self.rejection, self.rejection_code = network, rejection, rejection_code
        self.host = urlsplit(self.url).hostname or ""
        self.name = name or self.host
        context = ssl.create_default_context(cafile=ca)
        self.proxy = _uses_proxy()
        handlers: list[Any] = [_NoRedirect]
        if self.proxy:  # the proxy is the one resolving: only the name can be checked beforehand
            handlers.append(urllib.request.HTTPSHandler(context=context))
        else:
            handlers += [urllib.request.ProxyHandler({}), _Http(network), _Https(context, network)]
        self._open = urllib.request.build_opener(*handlers).open

    def _public(self, status_code: int) -> str:
        if status_code in (401, 403) and self.rejection_code:
            return msg(self.rejection_code, name=self.name[:1].upper() + self.name[1:], status=status_code)
        if status_code in (401, 403):
            text = self.rejection or msg("check_credentials")
            return msg(
                "remote_rejects_credentials",
                name=self.name[:1].upper() + self.name[1:],
                status=status_code,
                detail=text,
            )
        if status_code == 402:
            return msg("remote_no_credit", name=self.name[:1].upper() + self.name[1:])
        if status_code == 404:
            return msg("remote_not_found", name=self.name[:1].upper() + self.name[1:])
        if status_code == 429:
            return msg("remote_rate_limited", name=self.name[:1].upper() + self.name[1:])
        if status_code >= 500:
            return msg("remote_server_error", name=self.name[:1].upper() + self.name[1:], status=status_code)
        return msg("remote_refused", name=self.name[:1].upper() + self.name[1:], status=status_code)

    def _ask(self, method: str, path: str, body: Any, form: bytes | None, extra: Mapping[str, str]) -> Any:
        host = self.host
        for attempt in range(1, self.attempts + 1):
            status_code, asked_wait = 0, 0.0
            hdr = dict(self.headers() if callable(self.headers) else self.headers)
            data = form
            if form is not None:
                hdr["Content-Type"] = "application/x-www-form-urlencoded"
            elif body is not None:
                # bytes are JSON somebody already wrote, and signed: they go out exactly as they came
                data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
                hdr["Content-Type"] = "application/json"
            hdr |= extra
            if self.sign:
                hdr |= self.sign(method, self.url + path, data or b"")
            req = urllib.request.Request(  # noqa: S310 - the scheme is validated in the constructor
                self.url + path, data=data, headers=hdr, method=method
            )
            if self.proxy:
                check_destination(self.url, self.network)
            try:
                return self._open(req, timeout=self.wait)
            except urllib.error.HTTPError as e:
                slow_down = self.retry_body is not None and self.retry_body(e.code, _start_of(e))
                asked_wait = _retry_after(e)
                e.close()
                status_code = e.code
                failure, retry = f"{host} answered {e.code}", e.code in RETRYABLE or slow_down
                public = self._public(e.code)
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as e:
                failure = f"cannot connect to {host}: {_one_line(getattr(e, 'reason', e))}"
                public = msg("remote_unreachable", name=self.name)
                retry = True
            if not retry or attempt == self.attempts:
                log.debug("%s", failure)
                raise ExternalServiceError(failure, status_code, public=public)
            time.sleep(max(asked_wait, self.pause * 2 ** (attempt - 1)))
        raise AssertionError("unreachable")

    def json(
        self, method: str, path: str, body: Any = None, *, headers: Mapping[str, str] | None = None,
        form: bytes | None = None,
    ) -> Any:  # fmt: skip
        try:
            text = self._whole(method, path, body, form, headers or {})
            return json.loads(text) if text.strip() else {}
        except (OSError, ValueError, RecursionError, http.client.HTTPException) as e:
            raise ExternalServiceError(msg("response_unreadable", host=self.host)) from e

    def content(self, method: str, path: str) -> bytes:
        """An answer as it came, whole and with the same limits."""
        try:
            return self._whole(method, path, None, None, {})
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise ExternalServiceError(msg("response_unreadable", host=self.host)) from e

    def text(self, method: str, path: str) -> str:
        """An answer that is not JSON, whole and with the same limits."""
        try:
            return self._whole(method, path, None, None, {}).decode()
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise ExternalServiceError(msg("response_unreadable", host=self.host)) from e

    def _whole(self, method: str, path: str, body: Any, form: bytes | None, headers: Mapping[str, str]) -> bytes:
        with self._ask(method, path, body, form, headers) as r:
            pieces, read_bytes = [], 0
            limit = time.monotonic() + max(60.0, 3 * self.wait)
            while piece := r.read1(65_536):
                pieces.append(piece)
                read_bytes += len(piece)
                if read_bytes > self.max_response:
                    raise ExternalServiceError(msg("response_too_large", host=self.host))
                if time.monotonic() > limit:
                    raise ExternalServiceError(msg("response_too_slow", host=self.host))
        return b"".join(pieces)

    def send(self, path: str, body: Any, headers: Mapping[str, str]) -> int:
        """POST where only success matters: returns its status. Slack and Teams do not answer JSON. A ``body`` given
        as bytes is JSON already written, which is sent untouched."""
        with self._ask("POST", path, body, None, headers) as r:
            return int(r.status)

    def lines(self, method: str, path: str, body: Any = None, *, form: bytes | None = None) -> Iterator[dict[str, Any]]:
        """JSON objects separated by line breaks, without loading the whole response into memory."""
        try:
            with self._ask(method, path, body, form, {}) as r:
                total = 0
                while line := r.readline(MAX_LINE + 1):
                    total += len(line)
                    if len(line) > MAX_LINE or total > MAX_STREAM:
                        raise ExternalServiceError(msg("response_too_large", host=self.host))
                    if line.strip():
                        yield json.loads(line)
        except (OSError, ValueError, RecursionError, http.client.HTTPException) as e:
            raise ExternalServiceError(msg("response_cut", host=self.host)) from e
