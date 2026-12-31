from __future__ import annotations

import json
from datetime import timedelta

import pytest

from oaw.errors import ConfigError
from oaw.model import Rule
from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from oaw.waf.akamai import SPEC
from tests.waf import NOW, rule

TARGET = {"security_config": "Production", "config_id": "12345", "security_policy": "pol_1"}

# https://techdocs.akamai.com/application-security/reference/post-config-custom-rules; every effectiveTimePeriod of
# its examples carries milliseconds ("2021-08-05T01:00:00.000Z"), so the dates go out in that form


def test_the_exact_rule() -> None:
    out = compile_rule(rule("akamai"), "akamai", name="oaw-1", now=NOW)
    assert out.action == "alert"
    assert json.loads(out.body) == {
        "name": "oaw-1",
        "operation": "AND",
        "structured": True,
        "tag": ["oaw"],
        "conditions": [
            {"type": "asNumberMatch", "positiveMatch": True, "value": [str(CENTER[0])]},
            {"type": "requestHeaderMatch", "positiveMatch": True, "name": ["User-Agent"], "value": ["*Chrome/*"],
             "valueWildcard": True, "valueCase": True},
            {"type": "requestMethodMatch", "positiveMatch": True, "value": ["GET"]},
        ],
        "effectiveTimePeriod": {"startDate": "2027-01-01T00:00:00.000Z", "endDate": "2027-01-02T00:00:00.000Z"},
    }  # fmt: skip
    assert [w.code for w in out.warnings] == ["warn_akamai_activate", "warn_akamai_ua"]


def test_ja4_is_not_expressed() -> None:
    with pytest.raises(ConfigError, match="ja4"):
        compile_rule(Rule.of({"ja4": GO}), "akamai")


def test_the_old_client_lists_are_ignored_and_said() -> None:
    out = compile_rule(rule("akamai"), "akamai", options={"asn_lists": {str(CENTER[0]): "123_ASN"}})
    assert "123_ASN" not in out.body and "clientListMatch" not in out.body
    assert out.warnings[-1].code == "warn_akamai_asn_lists_ignored"  # type: ignore[attr-defined]


def test_hostile_text_is_only_json_escaped() -> None:
    hostile = 'a"b\\c d.(x)$ \u00f1'
    r = json.loads(SPEC.compile_rule({"ua": hostile}, "oaw", {"start": NOW}, NOW + timedelta(hours=1)).body)
    assert r["conditions"][0]["value"] == [f"*{hostile}*"]


@pytest.mark.parametrize("wildcard", ["ab*c", "ab?c"])
def test_wildcards_never_get_into_a_rule(wildcard: str) -> None:
    with pytest.raises(ValueError, match="ua"):
        Rule.of({"ua": wildcard})
