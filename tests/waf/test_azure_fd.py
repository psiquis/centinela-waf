from __future__ import annotations

import json
import re

from azure.mgmt.frontdoor import models as az

from oaw.waf import compile_rule
from tests.waf import rule

TARGET = {"subscription": "prod", "resource_group": "rg-edge", "policy": "EdgePolicy"}


def test_matches_the_sdk() -> None:
    r = json.loads(compile_rule(rule("azure_fd"), "azure_fd").body)
    assert re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", r["name"]) and r["action"] == az.ActionType.LOG.value
    variables, operators = {v.value for v in az.MatchVariable}, {v.value for v in az.Operator}
    for c in r["matchConditions"]:
        assert c["matchVariable"] in variables and c["operator"] in operators
        assert all(isinstance(v, str) for v in c["matchValue"])


def test_the_name_has_only_letters_and_digits() -> None:
    assert json.loads(compile_rule(rule("azure_fd"), "azure_fd", name="oaw-0a1b2c3d").body)["name"] == "OAW0a1b2c3d"
