from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pytest

from centinela.errors import ConfigError, ExternalServiceError, SourceError
from centinela.http import Client, validate_url
from centinela.sources import create_source, extract, rename_fields

SEC = {"S": "secret-key"}


def nd(*objs: Any) -> bytes:
    return b"\n".join(json.dumps(o).encode() for o in objs)


def test_extract() -> None:
    r = {"a": {"b": [1, 2]}, "h": [{"name": "Host", "value": "x"}, {"name": "user-agent", "value": "curl/8"}], "p.q": 3}
    assert extract(r, "a.b") == 1 and extract(r, "h[name=User-Agent].value") == "curl/8"
    assert extract(r, "p.q") == 3 and extract(r, "a.x.y") is None and extract(r, "h[name=No].value") is None
    assert rename_fields({"M": "GET"}, {"method": "M"}) == {"method": "GET"}


def test_file(tmp_path: Path) -> None:
    f = tmp_path / "x.jsonl.gz"
    with gzip.open(f, "wt") as g:
        g.write('{"t":"2027-01-01T00:00:00Z","x":1}\n\n{"t":1798761600500,"x":2}\n{"t":1798761660,"x":3}\n')
    read = create_source({"type": "file", "path": str(f), "time_field": "t"}, {}).read
    assert [r["x"] for r in read(1798761600, 1798761660)] == [1, 2]
    (tmp_path / "bad").write_text("{roto")
    with pytest.raises(SourceError, match="line 1"):
        list(create_source({"type": "file", "path": str(tmp_path / "bad")}, {}).read(0, 1))
    with pytest.raises(SourceError):
        list(create_source({"type": "file", "path": "/no/existe"}, {}).read(0, 1))


def test_splunk(server: Any, caplog: Any) -> None:
    cfg = {"type": "splunk", "url": server.url, "secret_env": "S", "query": "search index=waf"}
    server.responds = lambda _: (
        200,
        nd({"preview": True, "result": {"x": 0}}, {"preview": False, "result": {"x": 1}}),
    )
    assert list(create_source(cfg, SEC).read(10, 20)) == [{"x": 1}]
    p = server.requests[0]
    q = parse_qs(p["body"])
    assert p["path"] == "/services/search/v2/jobs/export" and p["headers"]["Authorization"] == "Bearer secret-key"
    assert (q["earliest_time"], q["latest_time"], q["output_mode"]) == (["10"], ["20"], ["json"])
    server.responds = lambda _: (200, nd({"messages": [{"type": "FATAL", "text": "no permission"}]}))
    with pytest.raises(SourceError, match="error in the search"):  # the foreign text, only to the log
        list(create_source(cfg, SEC).read(10, 20))
    assert "no permission" in caplog.text
    with pytest.raises(ConfigError):
        create_source({**cfg, "query": "index=waf"}, SEC)
    with pytest.raises(ConfigError):
        create_source(cfg, {})


def test_opensearch(server: Any) -> None:
    def r(p: dict[str, Any]) -> tuple[int, Any]:
        if p["method"] == "DELETE":
            return 200, {}
        x = [1, 2] if "scroll=2m" in p["path"] else []
        return 200, {"_scroll_id": "s", "timed_out": False, "_shards": {"failed": 0},
                     "hits": {"hits": [{"_source": {"x": i}} for i in x]}}  # fmt: skip

    server.responds = r
    cfg = {"type": "opensearch", "url": server.url, "index": "waf-*", "secret_env": "S", "user": "u",
           "filter": {"term": {"host": "a"}}}  # fmt: skip
    assert [d["x"] for d in create_source(cfg, SEC).read(10, 20)] == [1, 2]
    filter_value = server.requests[0]["json"]["query"]["bool"]["filter"]
    assert filter_value[0]["range"]["@timestamp"] == {"gte": 10_000, "lt": 20_000, "format": "epoch_millis"}
    assert filter_value[1] == cfg["filter"] and server.requests[0]["headers"]["Authorization"].startswith("Basic ")
    assert server.requests[-1]["method"] == "DELETE"
    server.responds = lambda _: (200, {"_shards": {"failed": 1}, "hits": {"hits": []}})
    with pytest.raises(SourceError, match="partial"):
        list(create_source(cfg, SEC).read(10, 20))


@pytest.mark.parametrize("stream", [False, True])
def test_xsiam(server: Any, stream: bool) -> None:
    rounds = iter(["PENDING", "SUCCESS"])

    def r(p: dict[str, Any]) -> tuple[int, Any]:
        if p["path"].endswith("start_xql_query"):
            return 200, {"reply": "q1"}
        if p["path"].endswith("stream"):
            return 200, nd({"x": 1}, {"x": 2})
        res = {"stream_id": "f"} if stream else {"data": [{"x": 1}, {"x": 2}]}
        return 200, {"reply": {"status": next(rounds), "number_of_results": 2, "results": res}}

    server.responds = r
    cfg = {"type": "xsiam", "url": server.url, "secret_env": "S", "key_id": 7, "query": "dataset = x",
           "key_type": "advanced", "pause": 0}  # fmt: skip
    assert [d["x"] for d in create_source(cfg, SEC).read(10, 20)] == [1, 2]
    p = server.requests[0]
    hdr = {k.lower(): v for k, v in p["headers"].items()}
    signature = hashlib.sha256(f"secret-key{hdr['x-xdr-nonce']}{hdr['x-xdr-timestamp']}".encode()).hexdigest()
    assert hdr["authorization"] == signature and hdr["x-xdr-auth-id"] == "7"
    assert p["json"]["request_data"]["timeframe"] == {"from": 10_000, "to": 19_999}


def test_incomplete_xsiam_fails(server: Any) -> None:
    cfg = {"type": "xsiam", "url": server.url, "secret_env": "S", "key_id": 7, "query": "x"}
    for body in (
        {"status": "PARTIAL_SUCCESS"},
        {"status": "SUCCESS", "number_of_results": 5, "results": {"data": [{}]}},
    ):
        server.responds = lambda p, c=body: (200, {"reply": "q" if "start" in p["path"] else c})
        with pytest.raises(SourceError):
            list(create_source(cfg, SEC).read(10, 20))


def test_http(server: Any) -> None:
    status_codes = iter([503, 200])
    server.responds = lambda _: (next(status_codes), {"ok": 1})
    assert Client(server.url, pause=0).json("GET", "/") == {"ok": 1}
    server.requests.clear()
    server.responds = lambda _: (302, {})
    with pytest.raises(ExternalServiceError, match="302"):  # the credential is not taken elsewhere
        Client(server.url, {"Authorization": "secret"}, pause=0).json("GET", "/")
    assert len(server.requests) == 1
    server.responds = lambda _: (401, {"echo": "secret"})
    with pytest.raises(ExternalServiceError) as e:
        Client(server.url, {"Authorization": "secret"}).json("GET", "/")
    assert "secret" not in str(e.value)
    for bad_one in ("ftp://x", "http://siem.example", "https://u:p@x", "nothing"):
        with pytest.raises(ConfigError):
            validate_url(bad_one)
    assert validate_url("http://siem.example/", allow_http=True) == "http://siem.example"
