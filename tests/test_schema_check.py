"""The comparison with the vendors' definitions needs the network; what it does with one does not."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from check_waf_schemas import SOURCES, WITHOUT, check, rules

from oaw.waf import REGISTRY

NAMES = {"Action": {"type": "string", "enum": ["Log", "Block"]}}
RULE = {
    "type": "object",
    "required": ["name", "action"],
    "properties": {
        "name": {"type": "string", "maxLength": 5},
        "action": {"$ref": "#/definitions/Action"},
        "priority": {"type": "integer", "minimum": 1},
    },
}


def test_a_rule_that_agrees_raises_nothing():
    assert check({"name": "a", "action": "Log", "priority": 1}, RULE, NAMES) == []


def test_each_kind_of_disagreement_is_said():
    found = check({"name": "too long", "priority": 0, "extra": 1}, RULE, NAMES)
    assert [x.split(":")[0] for x in found] == ["rule.extra", "rule.action", "rule.name", "rule.priority"]
    assert check({"name": "a", "action": "Drop"}, RULE, NAMES) == [
        "rule.action: 'Drop' is not one of the listed values"
    ]
    assert check({"name": 1, "action": "Log"}, RULE, NAMES) == ["rule.name: string expected, got 1"]


def test_every_waf_is_checked_or_says_why_not():
    assert set(SOURCES) | set(WITHOUT) == set(REGISTRY)
    assert not set(SOURCES) & set(WITHOUT)
    assert all(rules(waf) for waf in SOURCES)
