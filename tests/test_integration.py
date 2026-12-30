"""Against a real OpenSearch. It runs in continuous integration."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

import pytest

from centinela import engine
from centinela.config import parse_config
from centinela.service import Centinela
from centinela.simulator import PATHS, SENSITIVE, window
from tests.conftest import END

URL = os.environ.get("OPENSEARCH_URL", "")
pytestmark = [pytest.mark.integration, pytest.mark.skipif(not URL, reason="without OPENSEARCH_URL")]


def _ask(path: str, body: bytes, kind: str = "application/json", method: str = "POST") -> Any:
    r = urllib.request.Request(URL + path, body, {"Content-Type": kind}, method=method)
    return json.load(urllib.request.urlopen(r, timeout=120))


def test_real_opensearch(tmp_path: Any, history_data: Any) -> None:
    mapping = {"mappings": {"properties": {"@timestamp": {"type": "date", "format": "epoch_second"}}}}
    _ask("/waf-test", json.dumps(mapping).encode(), method="PUT")
    evs = window("scanner", 40)
    lines = []
    # the out-of-range event checks that the upper limit is not included
    for t, e in [*history_data, *((END, e) for e in evs), (END + 600, evs[0])]:
        lines += ['{"index":{}}', json.dumps({"@timestamp": t, **e})]
    for i in range(0, len(lines), 40_000):
        r = _ask("/waf-test/_bulk", ("\n".join(lines[i : i + 40_000]) + "\n").encode(), "application/x-ndjson")
        assert not r["errors"]
    _ask("/waf-test/_refresh", b"")
    cfg = parse_config({"database": str(tmp_path / "c.db"), "services": {"shop": {
        "waf": "cloudflare", "paths": PATHS, "sensitive_paths": SENSITIVE,
        "source": {"type": "opensearch", "url": URL, "index": "waf-test", "time_field": "@timestamp", "page": 1000,
                   "allow_http": True}}}})  # fmt: skip
    c = Centinela(cfg, {})
    s = cfg.services["shop"]
    assert c.read_window(s, END).valid_count == len(evs)
    assert c.backfill(s, 7, END + 300) == 7 * 144
    assert c.db.baseline("shop", END, 7).total == len(history_data)
    assert c.process(s, END)[0] == engine.ALERT_WITH_RULE
