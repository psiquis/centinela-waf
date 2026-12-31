from __future__ import annotations

import json

import botocore.session
from botocore.validate import ParamValidator

from oaw.model import Rule
from oaw.waf import compile_rule
from tests.waf import rule

TARGET = {"account_id": "123456789012", "web_acl": "blog-acl", "scope": "REGIONAL", "region": "eu-west-1"}


def test_matches_the_botocore_schema() -> None:
    r = json.loads(compile_rule(rule("aws"), "aws").body)
    api = botocore.session.get_session().get_service_model("wafv2")
    report = ParamValidator().validate(r, api.shape_for("Rule"))
    assert not report.has_errors(), report.generate_report()
    assert r["Action"] == {"Count": {}}
    one = json.loads(compile_rule(Rule.of({"asn": 1}), "aws").body)
    assert "AndStatement" not in one["Statement"]
