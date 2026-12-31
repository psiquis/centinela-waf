"""One file per WAF. Each has a ``TARGET``, a complete deployment target, which the common tests use too."""

from __future__ import annotations

from datetime import UTC, datetime
from importlib import import_module

from oaw.model import Rule
from oaw.simulator import CENTER, GO
from oaw.waf import CONDITIONS, REGISTRY

EVERYTHING = {"ja4": GO, "asn": CENTER[0], "ua": "Chrome/", "method": "GET", "path": "/api/"}
NOW = datetime(2027, 1, 1, tzinfo=UTC)


def rule(waf: str) -> Rule:
    """A rule with every condition that WAF expresses."""
    return Rule.of({k: v for k, v in EVERYTHING.items() if k in CONDITIONS[waf]})


def targets() -> dict[str, dict[str, str]]:
    """The ``TARGET`` of the test file of each registered WAF. It fails if one has no file."""
    return {waf: import_module(f"tests.waf.test_{waf}").TARGET for waf in REGISTRY}
