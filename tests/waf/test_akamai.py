from __future__ import annotations

import json

from oaw.simulator import CENTER
from oaw.waf import compile_rule
from tests.waf import NOW, rule

TARGET = {"security_config": "Production", "security_policy": "pol_1", "contract": "C-1"}


def test_expires_and_uses_the_client_list() -> None:
    ak = compile_rule(rule("akamai"), "akamai", now=NOW, options={"asn_lists": {str(CENTER[0]): "123_ASN"}})
    d = json.loads(ak.body)
    assert d["effectiveTimePeriod"] == {"startDate": "2027-01-01T00:00:00Z", "endDate": "2027-01-02T00:00:00Z"}
    assert {"type": "clientListMatch", "positiveMatch": True, "value": ["123_ASN"]} in d["conditions"]
    assert any("client list" in a for a in compile_rule(rule("akamai"), "akamai").warnings)
