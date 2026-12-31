"""AWS WAF logs in CloudWatch Logs, with Logs Insights queries signed with Signature Version 4.

Implemented from the vendor's documentation and never run against a real account. AWS WAF logs do not carry
the response status, so no status is read and nothing that needs it is computed.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from oaw.errors import ConfigError, ExternalServiceError, SourceError
from oaw.http import Client, Network
from oaw.messages import msg
from oaw.sources.common import HOST, moment, secret_of, setting, split_range

SERVICE = "logs"
CONTENT_TYPE = "application/x-amz-json-1.1"
TARGET = "Logs_20140328."
MAX_ROWS = 100_000  # documented maximum of one query
PAGE_ROWS = 10_000
TIME_FIELD = "minute"

# canonical field -> (name of the column of the result, field of the AWS WAF log record)
COLUMNS: dict[str, tuple[str, str]] = {
    "ip": ("client_ip", "httpRequest.clientIp"),
    "asn": ("client_asn", "clientAsn"),  # only logged if the web ACL has an ASN match statement
    "ja4": ("ja4_fingerprint", "ja4Fingerprint"),  # only CloudFront and load balancers
    "ua": ("user_agent", ""),  # parsed out of the list of headers
    "method": ("http_method", "httpRequest.httpMethod"),
    "path": ("uri", "httpRequest.uri"),
    "waf_action": ("waf_action", "action"),
}
FIELDS = {**{k: column for k, (column, _) in COLUMNS.items()}, "n": "n"}

_REGION = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]")
_KEY_ID = re.compile(r"[A-Z0-9]{16,128}")
_GROUP = re.compile(r"aws-waf-logs-[A-Za-z0-9_./#-]{0,498}")
_RUNNING = ("Scheduled", "Running")


def query_text(host: str, with_ip: bool) -> str:
    kept = {k: v for k, v in COLUMNS.items() if k != "ip" or with_ip}
    values = ", ".join(f'coalesce({source}, "") as {column}' for column, source in kept.values() if source)
    user_agent = COLUMNS["ua"][0]
    columns = ", ".join(column for column, _ in kept.values())
    escaped = host.replace(".", r"\.")
    return "\n".join([
        r'parse @message /(?i)\{"name":"host","value":"(?<request_host>[^"]*)"\}/',
        r'| parse @message /(?i)\{"name":"user-agent","value":"(?<agent>[^"]*)"\}/',
        rf"| filter request_host like /(?i)^{escaped}(:[0-9]+)?$/",
        f'| fields {values}, coalesce(agent, "") as {user_agent}',
        f"| stats count(*) as n by bin(1m) as {TIME_FIELD}, {columns}",
        f"| limit {MAX_ROWS}",
    ])  # fmt: skip


def sign(
    method: str, url: str, headers: Mapping[str, str], payload: bytes,
    key_id: str, secret: str, region: str, service: str, amz_date: str,
) -> str:  # fmt: skip
    """The Authorization header of Signature Version 4. ``headers`` are all the ones to sign, "host" included.
    Only for addresses without a query string, which is all this module uses."""
    lower = sorted((k.lower(), " ".join(v.split())) for k, v in headers.items())
    signed = ";".join(k for k, _ in lower)
    canonical = "\n".join([
        method, urlsplit(url).path or "/", "", "".join(f"{k}:{v}\n" for k, v in lower), signed,
        hashlib.sha256(payload).hexdigest(),
    ])  # fmt: skip
    day = amz_date[:8]
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = f"AWS4{secret}".encode()
    for part in (day, region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={signature}"


def _throttled(status_code: int, body: bytes) -> bool:
    """AWS answers 400, not 429, when it wants us to slow down."""
    return status_code == 400 and (b"ThrottlingException" in body or b"LimitExceededException" in body)


class AwsLogs:
    by_ranges = True
    sampled = False

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        if str(cfg.get("product", "aws")) != "aws":
            public = msg("log_source_wrong_waf", source="aws_logs")
            raise ConfigError("aws_logs reads AWS WAF only", public=public)
        self._target = ""  # operation of the call in progress, signed with it
        self.region = setting(cfg, "region", _REGION)
        self.key_id = setting(cfg, "access_key_id", _KEY_ID)
        self.group = setting(cfg, "log_group", _GROUP)
        self.host = setting(cfg, "host", HOST)
        # one secret per connection: "secret access key" or, for temporary credentials, "key:session token"
        self.secret, _, self.session_token = secret_of(cfg, env).partition(":")
        self.url = str(cfg.get("url") or f"https://logs.{self.region}.amazonaws.com").rstrip("/")
        self.max_wait, self.pause = float(cfg.get("max_wait", 300)), float(cfg.get("pause", 1.0))
        self.http = Client(
            self.url, ca=cfg.get("ca"), allow_http=bool(cfg.get("allow_http")), wait=float(cfg.get("wait", 60)),
            attempts=5, pause=self.pause, network=network, name="AWS CloudWatch Logs",
            sign=self._signed, retry_body=_throttled,
        )  # fmt: skip

    def _signed(self, method: str, url: str, payload: bytes) -> dict[str, str]:
        amz_date = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        headers = {"Content-Type": CONTENT_TYPE, "X-Amz-Date": amz_date}
        if self.session_token:
            headers["X-Amz-Security-Token"] = self.session_token
        headers["X-Amz-Target"] = self._target
        authorization = sign(
            method, url, {**headers, "Host": urlsplit(url).netloc}, payload,
            self.key_id, self.secret, self.region, SERVICE, amz_date,
        )  # fmt: skip
        return {**headers, "Authorization": authorization}

    def _call(self, action: str, body: dict[str, Any]) -> Any:
        self._target = TARGET + action
        r = self.http.json("POST", "/", body)
        if not isinstance(r, Mapping):
            raise SourceError(msg("aws_unexpected"))
        return r

    def _query(self, since: int, until: int, with_ip: bool) -> list[dict[str, Any]] | None:
        started = self._call(
            "StartQuery",
            {
                "logGroupName": self.group, "startTime": since, "endTime": until - 1,  # both inclusive
                "queryString": query_text(self.host, with_ip), "limit": MAX_ROWS,
            },
        )  # fmt: skip
        query_id = started.get("queryId")
        if not isinstance(query_id, str):
            raise SourceError(msg("aws_unexpected"))
        limit, wait = time.monotonic() + self.max_wait, min(self.pause, 0.5)
        while True:
            time.sleep(wait)
            r = self._call("GetQueryResults", {"queryId": query_id, "maxItems": PAGE_ROWS})
            status = r.get("status")
            if status == "Complete":
                break
            if status not in _RUNNING or time.monotonic() > limit:
                if status in _RUNNING:
                    self._stop(query_id)
                shown = status if isinstance(status, str) and status.isalpha() else "?"
                raise SourceError(msg("aws_query_failed", status=shown[:20]))
            wait = min(self.pause * 3, wait * 1.5)
        rows: list[dict[str, Any]] = []
        tokens: set[str] = set()
        while True:
            try:
                rows += [{str(c["field"]): c.get("value", "") for c in row} for row in r.get("results", [])]
            except (KeyError, TypeError, AttributeError) as e:
                raise SourceError(msg("aws_unexpected")) from e
            token = r.get("nextToken")
            if not token or len(rows) >= MAX_ROWS:
                break
            if not isinstance(token, str) or token in tokens:
                raise SourceError(msg("aws_unexpected"))
            tokens.add(token)
            time.sleep(min(self.pause, 0.2))
            r = self._call("GetQueryResults", {"queryId": query_id, "maxItems": PAGE_ROWS, "nextToken": token})
        if len(rows) >= MAX_ROWS:
            return None
        for row in rows:
            if (t := row.get(TIME_FIELD)) and isinstance(t, str):
                row[TIME_FIELD] = t.replace(" ", "T") + ("" if t.endswith("Z") else "+00:00")  # UTC, unmarked
        return rows

    def _stop(self, query_id: str) -> None:
        try:
            self._call("StopQuery", {"queryId": query_id})
        except (ExternalServiceError, SourceError):
            pass  # it ends by itself

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        yield from split_range(since, until, lambda a, b: self._query(a, b, True))

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        """Without the IP, which is not stored in the history."""
        for r in split_range(since, until, lambda a, b: self._query(a, b, False)):
            yield moment(r, TIME_FIELD), r
