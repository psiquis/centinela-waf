"""The sources that read a WAF vendor's own API, against a fake server. None has been run against the real service:
these tests check what is sent, and what is made of answers shaped as the documentation describes them."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import numpy as np
import pytest

from oaw import engine, wizard
from oaw.config import parse_config
from oaw.errors import ConfigError, ExternalServiceError, SourceError
from oaw.http import Network
from oaw.inventory import Inventory
from oaw.model import Traffic
from oaw.service import Core
from oaw.sources import aws_logs, azure_logs, capabilities, create_source
from oaw.store import Store
from oaw.waf import CONDITIONS
from tests.test_server import SetupSession, set_up

GUID = "11111111-2222-3333-4444-555555555555"
NOW = 1_800_000_000
JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"
ENV = {"S": "the-secret"}
AWS_ENV = {"S": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}


def f5_cfg(url: str, **extra: Any) -> dict[str, Any]:
    return {"type": "f5_xc", "url": url, "secret_env": "S", "namespace": "shop-prod", "load_balancer": "www",
            "pause": 0, **extra}  # fmt: skip


def azure_cfg(url: str, product: str = "azure_fd", **extra: Any) -> dict[str, Any]:
    return {"type": "azure_logs", "url": url, "login_url": url, "secret_env": "S", "tenant_id": GUID,
            "client_id": GUID, "workspace_id": GUID, "host": "www.example.com", "product": product,
            "pause": 0, **extra}  # fmt: skip


def aws_cfg(url: str, **extra: Any) -> dict[str, Any]:
    return {"type": "aws_logs", "url": url, "secret_env": "S", "region": "eu-west-1", "product": "aws",
            "access_key_id": "AKIDEXAMPLE000000", "log_group": "aws-waf-logs-shop", "host": "www.example.com",
            "pause": 0, **extra}  # fmt: skip


def core(tmp_path: Path, source: dict[str, Any], waf: str, env: dict[str, str]) -> Core:
    source = {k: v for k, v in source.items() if k != "product"}  # the configuration puts it, from the WAF
    cfg = parse_config(
        {"database": str(tmp_path / "t.db"), "services": {"web": {"waf": waf, "source": source, "paths": ["/login"]}}}
    )
    return Core(cfg, env, console=False)


def f5_record(**changes: Any) -> dict[str, Any]:
    r = {"time": "2027-01-15T08:00:01.123456789Z", "src_ip": "192.0.2.1", "as_number": "64500",
         "ja4_tls_fingerprint": JA4, "user_agent": "curl/8", "method": "GET", "req_path": "/login",
         "rsp_code": "401", "waf_action": "block"}  # fmt: skip
    return {**r, **changes}


# --- F5 Distributed Cloud ------------------------------------------------------


def test_f5_request_and_pagination(server: Any) -> None:
    pages = [
        {"logs": [json.dumps(f5_record())], "last_sort_values": {"last_doc_id": 17777788899, "last_timestamp": 1}},
        {"logs": [f5_record(rsp_code=0)], "last_sort_values": None},
    ]
    server.responds = lambda _: (200, pages.pop(0))
    source = create_source(f5_cfg(server.url), ENV)
    assert [r["rsp_code"] for r in source.read(NOW, NOW + 600)] == ["401", 0]
    first, second = server.requests
    assert first["path"] == "/api/data/namespaces/shop-prod/access_logs"
    assert first["headers"]["Authorization"] == "APIToken the-secret"
    body = first["json"]
    assert body["query"] == '{vh_name="ves-io-http-loadbalancer-www"}'
    assert (body["start_time"], body["end_time"]) == ("2027-01-15T08:00:00Z", "2027-01-15T08:10:00Z")
    assert body["limit"] == 500 and body["search_after"] is True and "sort_values" not in body
    # a number in the response, text in the next request: the scroll API page
    assert second["json"]["sort_values"] == {"last_doc_id": "17777788899", "last_timestamp": 1}


def test_f5_a_blocked_request_counts_as_mitigated(server: Any, tmp_path: Path) -> None:
    # "The value is 0 if the request is blocked": https://docs.f5.com/distributed-cloud/reference/access-logs-ref/
    logs = [f5_record(rsp_code=0), f5_record(rsp_code="0"), f5_record(rsp_code="200"), f5_record()]
    server.responds = lambda _: (200, {"logs": logs})
    c = core(tmp_path, f5_cfg(server.url), "f5_xc", ENV)
    read = c.read_window(c.cfg.services["web"], NOW)
    assert (read.valid_count, read.mitigated) == (4, 2)


def test_f5_does_not_loop_or_guess(server: Any) -> None:
    source = create_source(f5_cfg(server.url), ENV)
    server.responds = lambda _: (200, {"logs": [f5_record()], "last_sort_values": {"last_doc_id": "same"}})
    with pytest.raises(SourceError, match="unexpected"):
        list(source.read(NOW, NOW + 60))
    server.responds = lambda _: (200, {"records": []})  # another name for the array: never taken as "no traffic"
    with pytest.raises(SourceError, match="unexpected"):
        list(source.read(NOW, NOW + 60))


def test_f5_throttling(server: Any) -> None:
    answers = [(429, {}), (429, {}), (200, {"logs": [f5_record()]})]
    server.responds = lambda _: answers.pop(0)
    assert len(list(create_source(f5_cfg(server.url), ENV).read(NOW, NOW + 60))) == 1
    assert len(server.requests) == 3
    server.responds = lambda _: (429, {})
    with pytest.raises(ExternalServiceError) as e:
        list(create_source(f5_cfg(server.url), ENV).read(NOW, NOW + 60))
    assert e.value.status_code == 429 and "the-secret" not in str(e.value)


def test_f5_all_load_balancers_of_a_namespace(server: Any) -> None:
    def answer(p: dict[str, Any]) -> tuple[int, Any]:
        if p["method"] == "GET":
            return 200, {"items": [{"name": "b"}, {"name": "a"}, {"name": 'x"} or {'}]}
        return 200, {"logs": [f5_record(user_agent=p["json"]["query"])]}

    server.responds = answer
    rows = list(create_source(f5_cfg(server.url, load_balancer=""), ENV).read(NOW, NOW + 60))
    assert [r["user_agent"][-3:] for r in rows] == ['a"}', 'b"}']  # the odd name never reaches a query
    assert server.requests[0]["path"] == "/api/config/namespaces/shop-prod/http_loadbalancers"


def test_f5_missing_fields_and_hostile_values(server: Any, tmp_path: Path) -> None:
    good = [f5_record() for _ in range(96)]
    for r in good[:40]:
        del r["ja4_tls_fingerprint"]
        del r["as_number"]
    good[0] |= {"user_agent": {"a": ["b"]}, "as_number": "AS9999999999999", "n": 10**12}
    bad: list[Any] = ["not json", 7, f5_record(rsp_code={"x": 1}), f5_record(method=None)]
    server.responds = lambda _: (200, {"logs": [*good, *bad]})
    c = core(tmp_path, f5_cfg(server.url), "f5_xc", ENV)
    s = c.cfg.services["web"]
    read = c.read_window(s, NOW)
    assert (read.valid_count, read.invalid) == (96, 4)  # a record cannot say it counts for more than one
    missing = {x["name"]: x["percentage"] for x in c.missing_fields(s, read)}
    assert missing["ja4_tls_fingerprint"] == 42.0 and missing["as_number"] == 41.0
    assert {x.code for x in s.limits} == {"logs_sampled"}
    assert (
        missing["oaw_blocked"] == missing["src_ip"] == 2.0 and read.mitigated == 0
    )  # F5's "waf_action" is a recommendation: not used
    assert not read.mitigated
    server.responds = lambda _: (200, {"logs": [{"time": "2027-01-15T08:00:00Z"}]})
    with pytest.raises(SourceError, match="rsp_code"):
        c.read_window(s, NOW)


def test_f5_a_wrong_field_name_can_be_corrected(server: Any, tmp_path: Path) -> None:
    record = f5_record()
    record["response_code"] = record.pop("rsp_code")
    server.responds = lambda _: (200, {"logs": [record]})
    c = core(tmp_path, f5_cfg(server.url, fields={"status": "response_code"}), "f5_xc", ENV)
    assert c.read_window(c.cfg.services["web"], NOW).valid_count == 1


# --- Azure -----------------------------------------------------------------------


def azure_answer(rows: list[list[Any]], names: list[str], **extra: Any) -> dict[str, Any]:
    return {"tables": [{"name": "PrimaryResult", "columns": [{"name": n} for n in names], "rows": rows}], **extra}


FD_NAMES = ["minute", "sslJA4_s", "userAgent_s", "httpMethod_s", "requestUri_s", "httpStatusCode_s", "clientIp_s", "n"]
FD_ROW = ["2027-01-15T08:00:00Z", JA4, "curl/8", "GET", "/login", "401", "192.0.2.1", 7]


def azure_server(server: Any, answer: Any, lasts: int = 3600) -> list[str]:
    tokens: list[str] = []

    def respond(p: dict[str, Any]) -> tuple[int, Any]:
        if p["path"].endswith("/oauth2/v2.0/token"):
            tokens.append(f"tok{len(tokens)}")
            return 200, {"access_token": tokens[-1], "expires_in": lasts}
        return answer(p)

    server.responds = respond
    return tokens


def test_azure_token_query_and_reading(server: Any, tmp_path: Path) -> None:
    tokens = azure_server(server, lambda _: (200, azure_answer([FD_ROW], FD_NAMES)))
    c = core(tmp_path, azure_cfg(server.url), "azure_fd", ENV)
    s = c.cfg.services["web"]
    assert s.allowed_conditions == ("ja4", "ua", "method")  # no ASN in these logs; this WAF has no path rule
    read = c.read_window(s, NOW)
    assert (read.valid_count, read.invalid) == (7, 0)
    c.read_window(s, NOW)
    sign_in, query = server.requests[0], server.requests[1]
    assert sign_in["path"] == f"/{GUID}/oauth2/v2.0/token"
    assert parse_qs(sign_in["body"]) == {
        "grant_type": ["client_credentials"], "client_id": [GUID], "client_secret": ["the-secret"],
        "scope": [f"{server.url}/.default"],
    }  # fmt: skip
    assert query["path"] == f"/v1/workspaces/{GUID}/query" and query["headers"]["Authorization"] == "Bearer tok0"
    assert query["json"]["timespan"] == "2027-01-15T08:00:00Z/2027-01-15T08:10:00Z"
    kql = query["json"]["query"]
    for part in ('Category =~ "FrontDoorAccessLog"', 'hostName_s =~ "www.example.com"', "clientIp_s",
                 "TimeGenerated >= datetime(2027-01-15T08:00:00Z)", 'column_ifexists("sslJA4_s", "")'):  # fmt: skip
        assert part in kql
    assert len(tokens) == 1  # one token for both reads
    assert {x.code for x in s.limits} == {"no_asn", "no_waf_action"}


def test_azure_history_leaves_out_the_address(server: Any) -> None:
    names = [n for n in FD_NAMES if n != "clientIp_s"]
    azure_server(server, lambda _: (200, azure_answer([[*FD_ROW[:6], 7]], names)))
    source = create_source(azure_cfg(server.url), ENV)
    assert [t for t, _ in source.read_range(NOW, NOW + 600, 600)] == [NOW]  # type: ignore[attr-defined]
    assert "clientIp_s" not in server.requests[-1]["json"]["query"]


def test_azure_application_gateway(server: Any) -> None:
    azure_server(server, lambda _: (200, azure_answer([], [])))
    resource = f"/subscriptions/{GUID}/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw"
    cfg = azure_cfg(server.url, "azure_appgw", resource_id=resource)
    assert list(create_source(cfg, ENV).read(NOW, NOW + 60)) == []
    kql = server.requests[-1]["json"]["query"]
    for part in ("AGWAccessLogs", "AGWFirewallLogs", 'OriginalHost =~ "www.example.com"', resource,
                 'iff(blocked > 0, "Blocked", other)'):  # fmt: skip
        assert part in kql


def test_azure_token_is_renewed(server: Any) -> None:
    tokens = azure_server(server, lambda _: (200, azure_answer([FD_ROW], FD_NAMES)), lasts=1)
    source = create_source(azure_cfg(server.url), ENV)
    list(source.read(NOW, NOW + 60))
    list(source.read(NOW, NOW + 60))
    assert len(tokens) == 2  # one that is about to end is not used again

    calls = [401, 200]
    tokens = azure_server(server, lambda _: (calls.pop(0), azure_answer([FD_ROW], FD_NAMES)))
    assert len(list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 60))) == 1
    assert len(tokens) == 2  # refused once: a new token, and the query again


def test_azure_failures(server: Any) -> None:
    server.responds = lambda _: (400, {"error_description": "secret the-secret is wrong"})
    with pytest.raises(SourceError, match="token") as e:
        list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 60))
    assert "the-secret" not in f"{e.value} {e.value.public}"
    azure_server(server, lambda _: (200, azure_answer([FD_ROW], FD_NAMES, error={"code": "PartialError"})))
    with pytest.raises(SourceError, match="partial"):
        list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 60))
    azure_server(server, lambda _: (200, {"tables": [{"name": "PrimaryResult"}]}))
    with pytest.raises(SourceError, match="unexpected"):
        list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 60))
    answers = [429, 200]
    azure_server(server, lambda _: (answers.pop(0), azure_answer([FD_ROW], FD_NAMES)))
    assert len(list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 60))) == 1


def test_azure_halves_a_range_that_is_too_much(server: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(azure_logs, "MAX_ROWS", 3)

    def answer(p: dict[str, Any]) -> tuple[int, Any]:
        since, until = (datetime.fromisoformat(x).timestamp() for x in p["json"]["timespan"].split("/"))
        return 200, azure_answer([FD_ROW] * min(3, int(until - since) // 300), FD_NAMES)

    azure_server(server, answer)
    assert len(list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 1200))) == 4
    azure_server(server, lambda _: (200, azure_answer([FD_ROW] * 3, FD_NAMES)))
    with pytest.raises(SourceError, match="per minute"):
        list(create_source(azure_cfg(server.url), ENV).read(NOW, NOW + 600))


@pytest.mark.parametrize(
    "change",
    [
        {"host": 'a.com" or true //'}, {"host": "a.com\n| take 1"}, {"resource_id": '/subscriptions/x" or 1'},
        {"tenant_id": "../x"}, {"workspace_id": "x/../y"}, {"product": "cloudflare"},
    ],
)  # fmt: skip
def test_azure_rejects_what_could_leave_the_query(change: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        create_source(azure_cfg("http://127.0.0.1:1") | change, ENV)


# --- AWS --------------------------------------------------------------------------


def test_sigv4_known_vectors() -> None:
    """Two examples AWS publishes (the "get-vanilla" case of its test suite and the S3 GET Object example),
    written here from memory: the pages that could be fetched carry no signature. Both matching says the
    algorithm is right."""
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    got = aws_logs.sign(
        "GET", "https://examplebucket.s3.amazonaws.com/test.txt",
        {"Host": "examplebucket.s3.amazonaws.com", "Range": "bytes=0-9",
         "x-amz-content-sha256": hashlib.sha256(b"").hexdigest(), "x-amz-date": "20130524T000000Z"},
        b"", "AKIAIOSFODNN7EXAMPLE", secret, "us-east-1", "s3", "20130524T000000Z",
    )  # fmt: skip
    assert got.endswith("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
    got = aws_logs.sign(
        "GET", "https://example.amazonaws.com/", {"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"},
        b"", "AKIDEXAMPLE", AWS_ENV["S"], "us-east-1", "service", "20150830T123600Z",
    )  # fmt: skip
    assert got.endswith("Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")


def signed_right(p: dict[str, Any], secret: str) -> bool:
    """Recomputes the signature from what arrived at the server."""
    h = {k.lower(): v for k, v in p["headers"].items()}
    auth = h["authorization"]
    names = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
    scope = auth.split("Credential=")[1].split(",")[0].split("/", 1)[1]
    canonical = "\n".join([
        "POST", "/", "", "".join(f"{n}:{h[n]}\n" for n in names), ";".join(names),
        hashlib.sha256(p["body"].encode()).hexdigest(),
    ])  # fmt: skip
    key = f"AWS4{secret}".encode()
    for part in scope.split("/"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    to_sign = f"AWS4-HMAC-SHA256\n{h['x-amz-date']}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    expected = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return auth.endswith(f"Signature={expected}") and {"host", "x-amz-date", "x-amz-target"} <= set(names)


def aws_row(minute: str = "2027-01-15 08:00:00.000", **changes: str) -> list[dict[str, str]]:
    r = {"minute": minute, "client_asn": "64500", "ja4_fingerprint": JA4, "user_agent": "curl/8",
         "http_method": "GET", "uri": "/login", "client_ip": "192.0.2.1", "waf_action": "ALLOW", "n": "5"}  # fmt: skip
    return [{"field": k, "value": v} for k, v in (r | changes).items()]


def header(p: dict[str, Any], name: str) -> str:
    return next(str(v) for k, v in p["headers"].items() if k.lower() == name.lower())


def operation(p: dict[str, Any]) -> str:
    return header(p, "x-amz-target").split(".")[1]


def aws_server(server: Any, *pages: list[Any]) -> None:
    def respond(p: dict[str, Any]) -> tuple[int, Any]:
        if operation(p) == "StartQuery":
            return 200, {"queryId": "q1"}
        body = json.loads(p["body"])
        at = int(body.get("nextToken", "0"))
        r: dict[str, Any] = {"status": "Complete", "results": pages[at]}
        if at + 1 < len(pages):
            r["nextToken"] = str(at + 1)
        return 200, r

    server.responds = respond


def requests_of(server: Any) -> list[dict[str, Any]]:
    for p in server.requests:  # the content type of this API is not "application/json"
        p["json"] = json.loads(p["body"])
    return list(server.requests)


def test_aws_signed_requests_and_pages(server: Any) -> None:
    aws_server(server, [aws_row()], [aws_row(waf_action="BLOCK")])
    env = {"S": AWS_ENV["S"] + ":the-session-token"}
    rows = list(create_source(aws_cfg(server.url), env).read(NOW, NOW + 600))
    assert [r["waf_action"] for r in rows] == ["ALLOW", "BLOCK"] and rows[0]["minute"].endswith("+00:00")
    start, first, second = requests_of(server)
    assert [operation(p) for p in (start, first, second)] == ["StartQuery", "GetQueryResults", "GetQueryResults"]
    assert all(signed_right(p, AWS_ENV["S"]) for p in (start, first, second))
    assert header(start, "x-amz-security-token") == "the-session-token"
    assert "AKIDEXAMPLE000000/" in header(start, "authorization")
    assert "/eu-west-1/logs/aws4_request" in header(start, "authorization")
    assert header(start, "content-type") == "application/x-amz-json-1.1"
    body = start["json"]
    assert (body["logGroupName"], body["startTime"], body["endTime"]) == ("aws-waf-logs-shop", NOW, NOW + 599)
    assert r"www\.example\.com" in body["queryString"] and "httpRequest.clientIp" in body["queryString"]
    assert first["json"] == {"queryId": "q1", "maxItems": 10_000} and second["json"]["nextToken"] == "1"


def test_aws_waits_is_throttled_and_fails(server: Any) -> None:
    steps = [
        (400, {"__type": "ThrottlingException"}), (200, {"queryId": "q1"}), (200, {"status": "Running"}),
        (200, {"status": "Complete", "results": [aws_row()]}),
    ]  # fmt: skip
    server.responds = lambda _: steps.pop(0)
    assert len(list(create_source(aws_cfg(server.url), AWS_ENV).read(NOW, NOW + 60))) == 1 and not steps
    server.responds = lambda p: (200, {"queryId": "q"} if operation(p) == "StartQuery" else {"status": "Failed"})
    with pytest.raises(SourceError, match="Failed"):
        list(create_source(aws_cfg(server.url), AWS_ENV).read(NOW, NOW + 60))
    server.requests.clear()
    server.responds = lambda p: (200, {"queryId": "q"} if operation(p) == "StartQuery" else {"status": "Running"})
    with pytest.raises(SourceError):
        list(create_source(aws_cfg(server.url, max_wait=0), AWS_ENV).read(NOW, NOW + 60))
    assert operation(server.requests[-1]) == "StopQuery"
    server.requests.clear()
    server.responds = lambda _: (400, {"__type": "MalformedQueryException"})
    with pytest.raises(ExternalServiceError):
        list(create_source(aws_cfg(server.url), AWS_ENV).read(NOW, NOW + 60))
    assert len(server.requests) == 1  # only throttling is asked again


def test_aws_without_response_status(server: Any, tmp_path: Path) -> None:
    aws_server(server, [aws_row(), aws_row(client_asn="", ja4_fingerprint="", waf_action="BLOCK", uri="/x?")])
    c = core(tmp_path, aws_cfg(server.url), "aws", AWS_ENV)
    s = c.cfg.services["web"]
    assert not s.has_status and {x.code for x in s.limits} == {"no_status"}
    read = c.read_window(s, NOW)
    assert (read.valid_count, read.invalid, read.mitigated, read.e5xx) == (10, 0, 5, 0)
    assert not read.traffic().e4xx.sum()
    assert {x["field"] for x in c.missing_fields(s, read)} == {"asn", "ja4"}  # never "status"


def test_no_status_signals_are_not_computed(base: Traffic) -> None:
    rows = [(JA4, 64500, "|curl/|", "POST", "/login", 3_000, 0, 0, 0, 0, f"10.0.0.{i}", "/login", 0, 0)
            for i in range(3)]  # fmt: skip
    window = Traffic.from_rows(rows)
    window.status = np.zeros(3, dtype=np.int64)
    res = engine.analyze(window, base, sensitive=("/login",), without_status=True)
    assert res.signals and not {"errors", "probing"} & set(res.signals)
    assert not {"pct_4xx", "pct_probing", "pct_5xx"} & set(res.measurements)


@pytest.mark.parametrize(
    "change",
    [{"host": "a.com/ or 1"}, {"log_group": "other"}, {"log_group": 'aws-waf-logs-a"'}, {"region": "evil.example/#"}],
)
def test_aws_rejects_what_could_leave_the_query(change: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        create_source(aws_cfg("http://127.0.0.1:1") | change, AWS_ENV)


def test_aws_address_comes_from_the_region() -> None:
    cfg = aws_cfg("")
    assert create_source(cfg, AWS_ENV).url == "https://logs.eu-west-1.amazonaws.com"  # type: ignore[attr-defined]


def test_vendor_addresses_respect_the_network_list(server: Any) -> None:
    for cfg in (f5_cfg(server.url), aws_cfg(server.url), azure_cfg(server.url)):
        with pytest.raises((ExternalServiceError, SourceError)):
            list(create_source(cfg | {"url": "http://10.0.0.1", "login_url": "http://10.0.0.1", "allow_http": True},
                               AWS_ENV, Network()).read(NOW, NOW + 60))  # fmt: skip


# --- a week of history -------------------------------------------------------------


@pytest.mark.parametrize(("waf", "expected"), [("f5_xc", 28), ("azure_fd", 29), ("aws", 56)])
def test_seven_days_of_history_take_few_requests(server: Any, tmp_path: Path, waf: str, expected: int) -> None:
    if waf == "f5_xc":
        server.responds = lambda _: (200, {"logs": []})
        source, env = f5_cfg(server.url), ENV
    elif waf == "azure_fd":
        azure_server(server, lambda _: (200, azure_answer([], [])))
        source, env = azure_cfg(server.url), ENV
    else:
        aws_server(server, [])  # one page, empty
        source, env = aws_cfg(server.url), AWS_ENV
    c = core(tmp_path, source, waf, env)
    assert c.backfill(c.cfg.services["web"], 7, int(time.time())) == 7 * 144
    assert len(server.requests) == expected  # one query every six hours (and, on Azure, one token)


# --- choosing the source ------------------------------------------------------------


def test_capabilities() -> None:
    public = capabilities.public()
    assert set(public) == {"cloudflare", "aws", "azure_fd", "azure_appgw", "gcp_armor", "akamai", "f5_xc",
                           "f5_bigip", "imperva", "fastly"}  # fmt: skip
    for entry in public.values():
        assert entry["available"] == bool(entry["source_type"]) and entry["note_text"]
        assert entry["status"] in ("stable", "experimental") if entry["available"] else ("planned", "unavailable")
        assert entry["available"] or set(entry["conditions"].values()) == {"no"}
    assert public["aws"]["fields"]["status"] == "no" and public["azure_fd"]["conditions"]["asn"] == "no"
    assert public["f5_xc"]["sampled"] and public["cloudflare"]["sampled"]


def test_the_source_has_to_fit_the_waf(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        core(tmp_path, f5_cfg("https://x.example"), "aws", ENV)
    source = {k: v for k, v in azure_cfg("https://x.example").items() if k != "product"}
    with pytest.raises(ConfigError, match="do not carry asn"):
        parse_config({"services": {"web": {"waf": "azure_fd", "source": source, "conditions": ["asn", "ua"]}}})
    with pytest.raises(ConfigError, match="does not allow"):
        parse_config({"services": {"web": {"waf": "azure_fd", "source": source | {"fields": {"ua": "x"}}}}})
    with pytest.raises(ConfigError, match="template"):
        splunk = {"type": "splunk", "url": "https://s.example", "secret_env": "S", "query": "search x",
                  "template": "aws_logs"}  # fmt: skip
        parse_config({"services": {"web": {"waf": "aws", "source": splunk}}})
    db = Store(":memory:")
    inv = Inventory(db)
    inv.add_tenant("acme", "Acme")
    inv.add_connection("acme", "cf", "cloudflare", {})
    with pytest.raises(ConfigError, match="cannot read"):
        inv.add_service("acme", "web", {"waf": "aws", "connection": "cf", "zone": "0" * 32})
    with pytest.raises(ConfigError):
        inv.add_connection("acme", "az", "azure_logs", {"tenant_id": "x", "client_id": GUID, "workspace_id": GUID})
    db.close()


def test_from_the_console(server: Any, tmp_path: Path) -> None:
    soc: SetupSession = set_up(tmp_path)
    try:
        admin = soc.nav("admin")
        session = admin.get("/api/session")[1]
        assert session["log_sources"]["f5_xc"]["source_type"] == "f5_xc"
        assert session["siem_types"] == ["splunk", "opensearch", "xsiam"]
        assert [f["key"] for f in session["api_sources"]["f5_xc"]["service_fields"]] == ["namespace", "load_balancer"]
        path = "/api/tenants/acme/connections"
        new = {"id": "xc", "type": "f5_xc", "data": {"url": server.url}, "secret": "very-secret-token"}
        assert admin.post(path, new) == (200, {"ok": True, "id": "xc"})
        server.responds = lambda p: (200, {"items": [{"name": "one" if "load" in p["path"] else "shop"}]})
        assert admin.post(f"{path}/xc/sites", {}) == (200, {"namespaces": ["shop"]})
        assert admin.post(f"{path}/xc/sites", {"namespace": "shop"}) == (200, {"load_balancers": ["one"]})
        assert admin.post(f"{path}/xc/sites", {"namespace": "../x"})[0] == 422
        service = {"id": "xcweb", "waf": "f5_xc", "connection": "xc", "source": {"namespace": "shop"}}
        status_code, r = admin.post("/api/tenants/acme/services", service)
        assert status_code == 200 and "logs_sampled" in {w["code"] for w in r["warnings"]}
        status_code, r = admin.post("/api/tenants/acme/services", service | {"id": "other", "waf": "aws"})
        assert status_code == 422 and r["code"] == "log_source_wrong_waf"
        status_code, r = admin.post(f"{path}/xc", {"data": {"url": "https://elsewhere.example"}})
        assert status_code == 422  # the token is not sent to another address without typing it again
    finally:
        soc.soc.halt()


def test_the_patterns_are_also_good_for_a_browser() -> None:
    """The pattern attribute uses the "v" flag: inside brackets - / ( ) [ { } | have to be escaped, or nothing is
    checked."""
    for fields in capabilities.SERVICE_FIELDS.values():
        for f in fields:
            for inside in re.findall(r"\[((?:\\.|[^\]\\])*)\]", f["pattern"]):
                rest = re.sub(r"\\.|[a-zA-Z0-9]-[a-zA-Z0-9]", "", inside)
                assert not set(rest) & set("-/()[{}|"), (f["key"], inside)


GUIDS = {k: GUID for k in ("tenant_id", "client_id", "workspace_id")}


@pytest.mark.parametrize(("waf", "siem", "source"), [
    ("azure_appgw", {"type": "azure_logs", **GUIDS}, {"host": "www.example.com"}),
    ("azure_fd", {"type": "azure_logs", **GUIDS, "resource_id": "/subscriptions/x"}, {"resource_id": "/subscriptions/x"}),
    ("aws", {"type": "aws_logs", "region": "eu-west-1", "access_key_id": "A" * 16, "log_group": "aws-waf-logs-shop"},
     {"log_group": "aws-waf-logs-shop", "host": "www.example.com"}),
    ("f5_xc", {"type": "f5_xc", "url": "https://acme.example", "namespace": "shop"}, {"namespace": "shop"}),
])  # fmt: skip
def test_the_wizard_sets_up_the_api_of_the_waf(tmp_path: Path, waf: str, siem: dict[str, Any], source: Any) -> None:
    choice = {"waf": waf, "domains": [{"name": "www.example.com"}], "siem": siem, "secrets": {"SIEM_SECRET": "s"}}
    cfg, sec = wizard.build(choice, "x.db")
    saved = wizard.save(tmp_path / "oaw.toml", cfg, sec)
    s = saved.services["www-example-com"]
    assert s.waf == waf and source.items() <= s.source.items() and "load_balancer" not in s.source
    assert set(s.allowed_conditions) <= capabilities.fed_conditions(waf) & set(CONDITIONS[waf]) and s.allowed_conditions
    assert create_source(s.source, sec)
    with pytest.raises(ConfigError):  # not for another WAF
        wizard.build({**choice, "waf": "akamai"}, "x.db")
    needed = capabilities.CONNECTION_REQUIRED[siem["type"]][0]
    with pytest.raises(ConfigError, match=needed):
        wizard.build({**choice, "siem": {**siem, needed: " "}}, "x.db")
    two = {**choice, "domains": [{"name": "a.example.com"}, {"name": "b.example.com"}]}
    if waf == "f5_xc":  # it does not filter by website: two services would read the same
        with pytest.raises(ConfigError, match="one domain"):
            wizard.build(two, "x.db")
    else:
        assert len(wizard.build(two, "x.db")[0]["services"]) == 2
