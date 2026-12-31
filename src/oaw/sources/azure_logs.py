"""Azure Front Door and Application Gateway access logs, from a Log Analytics workspace, with KQL.

Implemented from the vendor's documentation and never run against a real workspace. Application Gateway is
read in resource-specific mode (AGWAccessLogs), whose columns are documented and include no JA4. The column names
of Front Door (AzureDiagnostics, name plus type suffix) are not documented: they are in the table below.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import quote, urlencode

from oaw.errors import ConfigError, ExternalServiceError, SourceError
from oaw.http import Client, Network
from oaw.messages import msg
from oaw.sources.common import HOST, iso, moment, secret_of, setting, split_range

API = "https://api.loganalytics.azure.com"
LOGIN = "https://login.microsoftonline.com"
MAX_ROWS = 100_000  # more than this in one query and the range is halved (the service allows 500,000)
TIME_FIELD = "minute"

# canonical field -> column. Front Door: all UNVERIFIED except the existence of the table and its category.
FRONT_DOOR = {
    "ip": "clientIp_s",
    "ja4": "sslJA4_s",
    "ua": "userAgent_s",
    "method": "httpMethod_s",
    "path": "requestUri_s",
    "status": "httpStatusCode_s",
    "n": "n",
}
FRONT_DOOR_HOST = "hostName_s"
# Application Gateway: documented columns. "action" comes from AGWFirewallLogs.
APP_GATEWAY = {
    "ip": "ClientIp",
    "ua": "UserAgent",
    "method": "HttpMethod",
    "path": "RequestUri",
    "status": "HttpStatus",
    "waf_action": "action",
    "n": "n",
}
APP_GATEWAY_HOST = "OriginalHost"

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_RESOURCE = re.compile(r"/subscriptions/[A-Za-z0-9._/()-]{1,400}")


def _columns(table: Mapping[str, str], with_ip: bool) -> list[str]:
    return [v for k, v in table.items() if k != "n" and (k != "ip" or with_ip)]


def front_door_query(host: str, resource: str, since: int, until: int, with_ip: bool) -> str:
    keep = _columns(FRONT_DOOR, with_ip)
    path = FRONT_DOOR["path"]
    values = [f'{c} = column_ifexists("{c}", "")' for c in keep if c != path]
    values.append(f'{path} = tostring(parse_url(tostring(column_ifexists("{path}", ""))).Path)')
    lines = [
        "AzureDiagnostics",
        f"| where TimeGenerated >= datetime({iso(since)}) and TimeGenerated < datetime({iso(until)})",
        '| where Category =~ "FrontDoorAccessLog"',
        # documented for classic Front Door only: rows of the other tiers in the same workspace have it empty
        '| extend received = column_ifexists("isReceivedFromClient_b", bool(null))',
        "| where isnull(received) or received != false",
        f'| where {FRONT_DOOR_HOST} =~ "{host}"',
        *([f'| where _ResourceId =~ "{resource}"'] if resource else []),
        "| extend " + ", ".join(values),
        f"| summarize n=count() by {TIME_FIELD}=bin(TimeGenerated, 1m), {', '.join(keep)}",
        f"| take {MAX_ROWS}",
    ]
    return "\n".join(lines)


def app_gateway_query(host: str, resource: str, since: int, until: int, with_ip: bool) -> str:
    keep = _columns(APP_GATEWAY, with_ip)
    path = APP_GATEWAY["path"]
    lines = [
        f"let t0=datetime({iso(since)}); let t1=datetime({iso(until)});",
        "let waf = AGWFirewallLogs | where TimeGenerated >= t0-1m and TimeGenerated < t1+1m",
        '  | summarize blocked=countif(Action == "Blocked"), other=take_any(Action) by TransactionId',
        '  | project TransactionId, action=iff(blocked > 0, "Blocked", other);',
        "AGWAccessLogs",
        "| where TimeGenerated >= t0 and TimeGenerated < t1",
        f'| where {APP_GATEWAY_HOST} =~ "{host}"',
        *([f'| where _ResourceId =~ "{resource}"'] if resource else []),
        "| join kind=leftouter waf on TransactionId",
        f'| extend {path} = tostring(split({path}, "?")[0])',
        f"| summarize n=count() by {TIME_FIELD}=bin(TimeGenerated, 1m), {', '.join(keep)}",
        f"| take {MAX_ROWS}",
    ]
    return "\n".join(lines)


_QUERIES = {"azure_fd": front_door_query, "azure_appgw": app_gateway_query}


class AzureLogs:
    by_ranges = True
    sampled = False

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        product = str(cfg.get("product", ""))
        if product not in _QUERIES:
            public = msg("log_source_wrong_waf", source="azure_logs")
            raise ConfigError("azure_logs reads Azure Front Door and Application Gateway only", public=public)
        self.build = _QUERIES[product]
        self.tenant_id = setting(cfg, "tenant_id", _GUID)
        self.client_id = setting(cfg, "client_id", _GUID)
        self.workspace = setting(cfg, "workspace_id", _GUID)
        self.host = setting(cfg, "host", HOST)
        self.resource = setting(cfg, "resource_id", _RESOURCE, optional=True)
        self.secret = secret_of(cfg, env)
        url = str(cfg.get("url", API)).rstrip("/")
        self.scope = f"{url}/.default"
        options: dict[str, Any] = {
            "ca": cfg.get("ca"), "allow_http": bool(cfg.get("allow_http")), "attempts": 5,
            "pause": float(cfg.get("pause", 1.0)), "network": network,
        }  # fmt: skip
        self.login = Client(str(cfg.get("login_url", LOGIN)), name="Microsoft Entra", wait=30, **options)
        self.api = Client(
            url, self._authorization, name="Azure Log Analytics", wait=float(cfg.get("wait", 200)), **options
        )
        self._token, self._expires = "", 0.0

    def _authorization(self) -> dict[str, str]:
        if not self._token or time.monotonic() >= self._expires:
            form = urlencode({
                "grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.secret,
                "scope": self.scope,
            }).encode()  # fmt: skip
            try:
                r = self.login.json("POST", f"/{quote(self.tenant_id)}/oauth2/v2.0/token", form=form)
            except ExternalServiceError as e:
                if e.status_code in (400, 401, 403):
                    public = msg("azure_sign_in_failed", status=e.status_code)
                    raise SourceError(f"Entra did not give a token ({e.status_code})", public=public) from e
                raise
            token = r.get("access_token") if isinstance(r, Mapping) else None
            if not isinstance(token, str) or not token.isprintable():
                raise SourceError(msg("azure_unexpected"))
            try:
                lasts = float(r.get("expires_in", 3_600))
            except (TypeError, ValueError):
                lasts = 3_600
            self._token, self._expires = token, time.monotonic() + max(0.0, lasts - 300)
        return {"Authorization": f"Bearer {self._token}", "Prefer": "wait=180"}

    def _query(self, since: int, until: int, with_ip: bool) -> list[dict[str, Any]] | None:
        body = {
            "query": self.build(self.host, self.resource, since, until, with_ip),
            "timespan": f"{iso(since)}/{iso(until)}",
        }
        path = f"/v1/workspaces/{quote(self.workspace)}/query"
        try:
            r = self.api.json("POST", path, body)
        except ExternalServiceError as e:
            if e.status_code != 401:
                raise
            self._token = ""  # the token may have been withdrawn before its time: once more with a new one
            r = self.api.json("POST", path, body)
        if not isinstance(r, Mapping) or r.get("error"):  # a 200 with PartialError is a partial answer
            raise SourceError(msg("azure_partial"))
        try:
            table = next(t for t in r["tables"] if t["name"] == "PrimaryResult")
            names = [str(c["name"]) for c in table["columns"]]
            rows = [dict(zip(names, row, strict=True)) for row in table["rows"]]
        except (KeyError, TypeError, ValueError, StopIteration) as e:
            raise SourceError(msg("azure_unexpected")) from e
        return None if len(rows) >= MAX_ROWS else rows

    def read(self, since: int, until: int) -> Iterator[dict[str, Any]]:
        yield from split_range(since, until, lambda a, b: self._query(a, b, True))

    def read_range(self, since: int, until: int, step: int) -> Iterator[tuple[int, dict[str, Any]]]:
        """Without the IP, which is not stored in the history."""
        for r in split_range(since, until, lambda a, b: self._query(a, b, False)):
            yield moment(r, TIME_FIELD), r
