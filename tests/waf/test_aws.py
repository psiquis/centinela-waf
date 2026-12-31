from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import botocore.session
import pytest
from botocore.validate import ParamValidator

from oaw.model import Rule
from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from oaw.waf.aws import SPEC
from tests.waf import NOW, rule

TARGET = {"account_id": "123456789012", "web_acl": "blog-acl", "scope": "REGIONAL", "region": "eu-west-1"}

# the Rule shape of https://github.com/boto/botocore/tree/develop/botocore/data/wafv2


def _text(field: dict[str, Any], position: str, value: str) -> dict[str, Any]:
    return {"ByteMatchStatement": {
        "FieldToMatch": field, "PositionalConstraint": position, "SearchString": value,
        "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}  # fmt: skip


def _validate(r: dict[str, Any]) -> None:
    api = botocore.session.get_session().get_service_model("wafv2")
    report = ParamValidator().validate(r, api.shape_for("Rule"))
    assert not report.has_errors(), report.generate_report()


@pytest.mark.parametrize("action", ["Count", "Challenge", "Captcha", "Block"])
def test_the_exact_rule(action: str) -> None:
    out = compile_rule(rule("aws"), "aws", name="oaw-1", options={"action": action})
    r = json.loads(out.body)
    _validate(r)
    assert r == {
        "Name": "oaw-1",
        "Priority": 100,
        "Statement": {"AndStatement": {"Statements": [
            _text({"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}, "EXACTLY", GO),
            {"AsnMatchStatement": {"AsnList": [CENTER[0]]}},
            _text({"SingleHeader": {"Name": "user-agent"}}, "CONTAINS", "Chrome/"),
            _text({"Method": {}}, "EXACTLY", "GET"),
            _text({"UriPath": {}}, "STARTS_WITH", "/api/"),
        ]}},
        "Action": {action: {}},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "oaw-1"},
    }  # fmt: skip
    codes = [w.code for w in out.warnings]
    extra = {"Count": [], "Challenge": ["warn_aws_challenge"], "Captcha": ["warn_aws_challenge"],
             "Block": ["warn_aws_block"]}[action]  # fmt: skip
    assert codes == [*extra, "warn_aws_priority", "warn_aws_ja4", "warn_aws_forwarded_ip", "warn_aws_searchstring"]


def test_one_condition_needs_no_and() -> None:
    out = compile_rule(Rule.of({"asn": 1}), "aws", options={"priority": 0})
    r = json.loads(out.body)
    assert r["Priority"] == 0 and r["Statement"] == {"AsnMatchStatement": {"AsnList": [1]}}
    assert "warn_aws_searchstring" not in [w.code for w in out.warnings]


def test_hostile_text_stays_a_literal() -> None:
    hostile = 'a"b\\c d.*(x)$ \u00f1'
    r = json.loads(SPEC.compile_rule({"ua": hostile}, "oaw", {"start": NOW}, datetime.max).body)
    assert r["Statement"] == _text({"SingleHeader": {"Name": "user-agent"}}, "CONTAINS", hostile)
