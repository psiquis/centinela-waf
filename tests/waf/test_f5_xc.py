from __future__ import annotations

import json

from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from tests.waf import NOW, rule

TARGET = {"tenant": "acme", "namespace": "prod", "load_balancer": "web-lb"}


def test_expires_and_expresses_every_condition() -> None:
    f5 = json.loads(compile_rule(rule("f5_xc"), "f5_xc", now=NOW).body)["spec"]
    assert f5["expiration_timestamp"] == "2027-01-02T00:00:00Z" and f5["path"] == {"prefix_values": ["/api/"]}
    assert f5["ja4_tls_fingerprint"] == {"exact_values": [GO]} and f5["asn_list"] == {"as_numbers": [CENTER[0]]}
