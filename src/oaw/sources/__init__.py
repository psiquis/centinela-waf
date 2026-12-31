"""Read connectors. Each one delivers the records of a window or fails: never halfway."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import re
import secrets
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote, urlencode

from oaw.clients.cloudflare import API, Analytics, Cloudflare
from oaw.errors import ConfigError, ExternalServiceError, SourceError
from oaw.http import Client, Network
from oaw.messages import msg
from oaw.sources import aws_logs, azure_logs, f5_xc
from oaw.sources.common import seconds

log = logging.getLogger("oaw")

# Field names according to the log source. They can be changed one by one in the configuration.
# What is not in a template has to be filled in by hand: see "queries.templates".
FIELD_TEMPLATES: dict[str, dict[str, str]] = {
    "normalized": {
        "ip": "ip", "asn": "asn", "ja4": "ja4", "ua": "ua", "method": "method", "path": "path",
        "status": "status", "waf_action": "waf_action", "n": "n",
    },
    "cloudflare": {
        "ip": "ClientIP", "asn": "ClientASN", "ja4": "JA4", "ua": "ClientRequestUserAgent",
        "method": "ClientRequestMethod", "path": "ClientRequestPath", "status": "EdgeResponseStatus",
        "waf_action": "SecurityAction", "n": "n",
    },
    "akamai": {
        "ip": "cliIP", "asn": "asn", "ua": "UA", "method": "reqMethod", "path": "reqPath", "status": "statusCode", "n": "n",
    },
    "aws_alb": {
        "ip": "client_ip", "ua": "user_agent", "method": "request_verb", "path": "request_url",
        "status": "elb_status_code", "n": "n",
    },
    "cloudfront": {
        "ip": "c-ip", "ua": "cs(User-Agent)", "method": "cs-method", "path": "cs-uri-stem", "status": "sc-status",
        "n": "n",
    },
    "azure_fd": {
        "ip": "properties.clientIp", "ua": "properties.userAgent", "method": "properties.httpMethod",
        "path": "properties.requestUri", "status": "properties.httpStatusCode", "n": "n",
    },
    "f5_xc": {
        "ip": "src_ip", "asn": "as_number", "ja4": "ja4_tls_fingerprint", "ua": "user_agent",
        "method": "method", "path": "req_path", "status": "rsp_code", "n": "n",
    },
}  # fmt: skip

FIELD_TEMPLATES["cloudflare_analytics"] = Analytics.FIELDS
FIELD_TEMPLATES["f5_xc_logs"] = f5_xc.FIELDS
FIELD_TEMPLATES["azure_fd_logs"] = azure_logs.FRONT_DOOR
FIELD_TEMPLATES["azure_appgw_logs"] = azure_logs.APP_GATEWAY
FIELD_TEMPLATES["aws_logs"] = aws_logs.FIELDS

# templates that belong to a vendor-API source: (source type, WAF) -> template
API_TEMPLATES: dict[tuple[str, str], str] = {
    ("cloudflare", "cloudflare"): "cloudflare_analytics",
    ("f5_xc", "f5_xc"): "f5_xc_logs",
    ("azure_logs", "azure_fd"): "azure_fd_logs",
    ("azure_logs", "azure_appgw"): "azure_appgw_logs",
    ("aws_logs", "aws"): "aws_logs",
}
_VENDOR_SOURCES: dict[str, Callable[..., Source]] = {}

_SELECTOR = re.compile(r"(.+)\[(\w+)=([^\]]+)\]")


def extract(record: Any, url_path: str) -> Any:
    """Reads ``a.b.c`` and also ``headers[name=User-Agent].value`` in lists of pairs."""
    if isinstance(record, Mapping) and url_path in record:
        value = record[url_path]
    else:
        value = record
        for piece in url_path.split("."):
            sel = _SELECTOR.fullmatch(piece)
            key = sel[1] if sel else piece
            if not isinstance(value, Mapping):
                return None
            value = value.get(key)
            if sel:
                if not isinstance(value, list):
                    return None
                value = next(
                    (x for x in value if isinstance(x, Mapping) and str(x.get(sel[2])).lower() == sel[3].lower()), None
                )
    return value[0] if isinstance(value, list) and value else value


def rename_fields(record: Mapping[str, Any], field_names: Mapping[str, str]) -> dict[str, Any]:
    return {destination: extract(record, origin) for destination, origin in field_names.items()}


class Source(Protocol):
    by_ranges: bool  # whether it can read several windows at once, with "read_range"

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        """Records with ``since <= time < until``, in UTC seconds."""
        ...


class File:
    """JSON lines, compressed or not. Useful for tests and for whatever has no connector."""

    by_ranges = True

    def __init__(self, cfg: Mapping[str, Any]):
        self.path, self.elapsed = str(cfg["path"]), str(cfg.get("time_field", "time"))

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        return (record for _, record in self.read_range(since, until, 0))

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        try:
            open_one: Any = gzip.open if self.path.endswith(".gz") else open
            with sys.stdin if self.path == "-" else open_one(self.path, "rt", encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    if not line.strip():
                        continue
                    try:
                        reg = json.loads(line)
                        t = seconds(extract(reg, self.elapsed))
                    except (ValueError, TypeError, RecursionError) as e:
                        raise SourceError(f"{self.path}, line {i}: {e}") from e
                    if since <= t < until:
                        yield int(t), reg
        except (OSError, EOFError) as e:
            raise SourceError(f"cannot read {self.path}: {e}") from e


def _moment(record: Mapping[str, Any], field_name: str) -> int:
    try:
        return int(seconds(extract(record, field_name)))
    except (ValueError, TypeError) as e:
        raise SourceError(f'a result has no understandable time in "{field_name}"') from e


class Splunk:
    """REST search API, with streaming export."""

    def __init__(self, cfg: Mapping[str, Any], client: Client):
        self.http, self.query = client, str(cfg["query"]).strip()
        if not self.query.startswith(("search ", "|")):
            raise ConfigError("the Splunk query must start with 'search' or with '|'")
        # only a query that groups by time can be used to read several windows at once
        self.by_ranges = "{step}" in self.query

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        return self._export(since, until, until - since)

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        for r in self._export(since, until, step):
            yield _moment(r, "_time"), r

    def _export(self, since: int, until: int, step: int) -> Iterator[dict[str, Any]]:
        form = urlencode({
            "search": self.query.replace("{step}", str(step)), "earliest_time": since, "latest_time": until,
            "output_mode": "json", "preview": "false"}).encode()  # fmt: skip
        for line in self.http.lines("POST", "/services/search/v2/jobs/export", form=form):
            for m in line.get("messages", ()):
                if m.get("type") in ("FATAL", "ERROR"):
                    log.error("Splunk: %s", " ".join(str(m.get("text", "error")).split())[:300])
                    public = "Splunk did not complete the search. The detail is in the server log."
                    raise SourceError("Splunk returned an error in the search", public=public)
            if "result" in line and not line.get("preview"):
                yield line["result"]


def either_field(clause: Any) -> Any:
    """A single "field.keyword" term also matches the field as it is: with ECS mappings the field is already a
    keyword and the sub-field does not exist, which silently gave zero records."""
    term = clause.get("term") if isinstance(clause, Mapping) and set(clause) == {"term"} else None
    if not isinstance(term, Mapping) or len(term) != 1:
        return clause
    ((name, value),) = term.items()
    if not str(name).endswith(".keyword"):
        return clause
    both = [{"term": {name.removesuffix(".keyword"): value}}, {"term": {name: value}}]
    return {"bool": {"should": both, "minimum_should_match": 1}}


class OpenSearch:
    """OpenSearch, Wazuh Indexer and Elasticsearch, with the scroll API they share."""

    by_ranges = True

    def __init__(self, cfg: Mapping[str, Any], client: Client):
        self.http, self.index_name = client, str(cfg["index"])
        self.elapsed, self.page = str(cfg.get("time_field", "@timestamp")), int(cfg.get("page", 5_000))
        self.filter_value = cfg.get("filter")
        # only what is used is asked for: raw documents carry cookies, headers and bodies
        self.columns = sorted(cfg.get("columns") or ())

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        for r in self.read(since, until):
            yield _moment(r, self.elapsed), r

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        read_span = {"range": {self.elapsed: {"gte": since * 1000, "lt": until * 1000, "format": "epoch_millis"}}}
        body = {
            "size": self.page, "sort": ["_doc"],
            "query": {"bool": {"filter": [read_span, *([either_field(self.filter_value)] if self.filter_value else [])]}},
        }  # fmt: skip
        if self.columns:
            body["_source"] = self.columns
        r = self.http.json("POST", f"/{quote(self.index_name, safe=',*-_.')}/_search?scroll=2m", body)
        sid = r.get("_scroll_id")
        try:
            while True:
                if r.get("timed_out") or r.get("_shards", {}).get("failed"):
                    raise SourceError("OpenSearch returned partial results")
                hits = r.get("hits", {}).get("hits", [])
                if not hits:
                    return
                yield from (h["_source"] for h in hits)
                r = self.http.json("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": sid})
                sid = r.get("_scroll_id", sid)
        finally:
            if sid:
                try:
                    self.http.json("DELETE", "/_search/scroll", {"scroll_id": [sid]})
                except ExternalServiceError:
                    pass  # it expires by itself after two minutes


class Xsiam:
    """XQL queries of Cortex XSIAM and XDR."""

    by_ranges = False

    def __init__(self, cfg: Mapping[str, Any], client: Client):
        self.http, self.query = client, str(cfg["query"])
        self.limit, self.pause = float(cfg.get("max_wait", 300)), float(cfg.get("pause", 3))

    def _call(self, action: str, data: dict[str, Any]) -> Any:
        return self.http.json("POST", f"/public_api/v1/xql/{action}", {"request_data": data}).get("reply")

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        # the XQL range includes the last millisecond
        read_span = {"from": since * 1000, "to": until * 1000 - 1}
        qid = self._call("start_xql_query", {"query": self.query, "timeframe": read_span})
        if not isinstance(qid, str):
            raise SourceError("XSIAM did not accept the query")
        end = time.monotonic() + self.limit
        while True:
            r = self._call("get_query_results", {"query_id": qid, "pending_flag": True, "format": "json"})
            status = r.get("status") if isinstance(r, dict) else None
            if status == "SUCCESS":
                break
            if status != "PENDING":
                raise SourceError(f"XSIAM finished the query with status {status}")
            if time.monotonic() > end:
                raise SourceError("XSIAM did not finish the query in time")
            time.sleep(self.pause)
        res = r.get("results") or {}
        expected_items, seen_items = int(r.get("number_of_results") or 0), 0
        if res.get("stream_id"):
            rows: Any = self.http.lines(
                "POST", "/public_api/v1/xql/get_query_results_stream",
                {"request_data": {"stream_id": res["stream_id"], "is_gzip_compressed": False}},
            )  # fmt: skip
        else:
            rows = res.get("data") or []
        for row in rows:
            seen_items += 1
            yield row
        if seen_items < expected_items:
            raise SourceError(f"XSIAM announced {expected_items} results and {seen_items} arrived")


def _xsiam_headers(cfg: Mapping[str, Any], key: str) -> Any:
    ident = str(cfg["key_id"])
    if cfg.get("key_type", "standard") == "standard":
        return {"Authorization": key, "x-xdr-auth-id": ident}

    def advanced() -> dict[str, str]:
        nonce, ms = secrets.token_hex(32), str(int(time.time() * 1000))
        signature = hashlib.sha256(f"{key}{nonce}{ms}".encode()).hexdigest()
        return {"Authorization": signature, "x-xdr-auth-id": ident, "x-xdr-nonce": nonce, "x-xdr-timestamp": ms}

    return advanced


@dataclass(frozen=True)
class SourceKind:
    """What has to be known about a log source. The lists in the rest of the program come from here."""

    name: str
    options: frozenset[str]  # what can be put in a connection of this type
    with_secret: bool  # cannot be used without a secret
    summary: str = ""
    where: str = ""  # how to get the credential
    vendor_api: bool = False  # reads the WAF vendor's own API: there is no query to write
    default_url: bool = False  # the address is known: a connection may leave it out
    sampled: bool = False  # the records are a sample: counts are not totals


def _options(*names: str) -> frozenset[str]:
    return frozenset(names)


SOURCE_KINDS: dict[str, SourceKind] = {
    "cloudflare": SourceKind(
        msg("source_name_cloudflare"), _options("url", "pause"), True, msg("source_summary_cloudflare"),
        msg("source_where_cloudflare"), default_url=True, sampled=True,
    ),
    "splunk": SourceKind(
        "Splunk", _options("url", "ca", "allow_http", "wait"), True, msg("source_summary_splunk"),
        msg("source_where_splunk"),
    ),
    "opensearch": SourceKind(
        msg("source_name_opensearch"), _options("url", "user", "ca", "allow_http", "wait", "page"), False,
        msg("source_summary_opensearch"), msg("source_where_opensearch"),
    ),
    "xsiam": SourceKind(
        "Cortex XSIAM",
        _options("url", "key_id", "key_type", "ca", "allow_http", "wait", "max_wait", "pause"), True,
        msg("source_summary_xsiam"), msg("source_where_xsiam"),
    ),
    "file": SourceKind("File", _options("path"), False),
    "f5_xc": SourceKind(
        "F5 Distributed Cloud API", _options("url", "ca", "allow_http", "wait", "pause"), True,
        vendor_api=True, sampled=True,
    ),
    "azure_logs": SourceKind(
        "Azure Log Analytics",
        _options(
            "url", "login_url", "tenant_id", "client_id", "workspace_id", "ca", "allow_http", "wait", "pause"
        ),
        True, vendor_api=True, default_url=True,
    ),
    "aws_logs": SourceKind(
        "AWS CloudWatch Logs",
        _options("url", "region", "access_key_id", "ca", "allow_http", "wait", "max_wait", "pause"), True,
        vendor_api=True, default_url=True,
    ),
}  # fmt: skip
_VENDOR_SOURCES |= {"f5_xc": f5_xc.F5AccessLogs, "azure_logs": azure_logs.AzureLogs, "aws_logs": aws_logs.AwsLogs}

_NO_SECRET = msg("connection_secret_missing")
_MISSING = {
    "query": msg("connection_query_missing"),
    "index": msg("connection_index_missing"),
    "url": msg("connection_url_missing"),
    "key_id": msg("connection_key_id_missing"),
    "zone": msg("connection_zone_missing"),
}


def create_source(cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None) -> Source:
    kind = cfg.get("type")
    try:
        if kind == "file":
            return File(cfg)
        if kind in _VENDOR_SOURCES:
            return _VENDOR_SOURCES[str(kind)](cfg, env, network)
        if kind == "cloudflare":
            token = env.get(str(cfg["secret_env"]), "")
            if not token:
                raise ConfigError(f"environment variable {cfg['secret_env']} is not set", public=_NO_SECRET)
            api = Cloudflare(token, str(cfg.get("url", API)), pause=float(cfg.get("pause", 1.1)), network=network)
            return Analytics(api, str(cfg["zone"]), bool(cfg.get("with_ja4")))
        if kind not in SOURCE_KINDS:
            raise ConfigError(f"unknown source: {kind}", public=msg("source_type_not_valid"))
        hdr: Any = {}
        if cfg.get("secret_env"):
            secret = env.get(str(cfg["secret_env"]), "")
            if not secret:
                raise ConfigError(f"environment variable {cfg['secret_env']} is not set", public=_NO_SECRET)
            if kind == "xsiam":
                hdr = _xsiam_headers(cfg, secret)
            elif kind == "splunk":
                hdr = {"Authorization": f"Bearer {secret}"}
            elif cfg.get("user"):
                pair = base64.b64encode(f"{cfg['user']}:{secret}".encode()).decode()
                hdr = {"Authorization": f"Basic {pair}"}
            else:
                hdr = {"Authorization": f"ApiKey {secret}"}
        elif kind != "opensearch":
            raise ConfigError(f"the {kind} source needs secret_env", public=_NO_SECRET)
        client = Client(
            str(cfg["url"]), hdr, ca=cfg.get("ca"), allow_http=bool(cfg.get("allow_http")),
            wait=float(cfg.get("wait", 120)), network=network,
            name="OpenSearch" if kind == "opensearch" else SOURCE_KINDS[str(kind)].name,
        )  # fmt: skip
        classes: dict[str, Callable[..., Source]] = {"splunk": Splunk, "opensearch": OpenSearch, "xsiam": Xsiam}
        return classes[str(kind)](cfg, client)
    except KeyError as e:
        public = _MISSING.get(str(e.args[0]), msg("connection_data_missing"))
        raise ConfigError(f"the {kind} source is missing {e.args[0]}", public=public) from e
