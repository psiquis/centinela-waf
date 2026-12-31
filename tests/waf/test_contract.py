"""What every WAF has to fulfil. A new one is checked here as soon as it is registered."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

from oaw import i18n
from oaw.config import parse_config
from oaw.deploy import deploy_block, validate_target
from oaw.messages import CATALOG
from oaw.model import FIELDS, Rule
from oaw.sources import FIELD_TEMPLATES
from oaw.waf import REGISTRY, compile_rule
from oaw.waf.base import iso
from tests.waf import EVERYTHING, NOW, rule, targets

ALL = pytest.mark.parametrize("waf", list(REGISTRY))


@ALL
def test_the_description_is_complete(waf: str) -> None:
    w = REGISTRY[waf]
    assert w.id == waf and re.fullmatch(r"[a-z][a-z0-9_]*", waf) and w.name
    assert w.conditions and set(w.conditions) <= set(FIELDS)
    assert w.template in FIELD_TEMPLATES
    assert set(w.options) <= {"action", "priority", "asn_lists", "ip_source"}
    assert ("priority" in w.options) == (w.priority != (0, 0))
    assert w.actions and ("action" in w.options) == (len(w.actions) > 1), "several actions need the option"
    # what goes out unless somebody chooses otherwise is never noticed by a visitor
    assert not w.actions[0].visible and not w.actions[0].blocks
    assert all(a.visible for a in w.actions if a.blocks)
    optional = {f.key for f in w.target if f.optional}
    assert all(set(keys) <= optional for keys in w.one_of.values()) and set(w.one_of) <= set(w.labels)
    assert all(bool(f.pattern) != bool(f.choices) for f in w.target)


@ALL
def test_its_texts_exist_in_both_languages(waf: str) -> None:
    w = REGISTRY[waf]
    codes = {f"waf_where_{waf}", f"deploy_path_{waf}", f"deploy_order_{waf}", w.by_hand, *(a.effect for a in w.actions)}
    for action in w.actions:
        op = {"action": action.name} if "action" in w.options else {}
        for conditions in ([c] for c in w.conditions):
            compiled = compile_rule(Rule.of({c: EVERYTHING[c] for c in conditions}), waf, options=op)
            codes |= {getattr(x, "code", "") for x in compiled.warnings}
    assert codes <= set(CATALOG)
    for code in codes:
        assert i18n.server_text("es", code, {}, "missing") != "missing", code
    names = {f"target.{f.key}" for f in w.target} | {f"target.{x}" for x in w.labels}
    assert names | {f"waf_action.{a.name}" for a in w.actions} <= set(i18n.catalog("en"))


@ALL
def test_every_action_compiles_and_goes_out_as_asked(waf: str) -> None:
    w = REGISTRY[waf]
    for action in w.actions:
        op = {"action": action.name} if "action" in w.options else {}
        out = compile_rule(rule(waf), waf, name="oaw-0a1b2c3d", options=op, now=NOW)
        assert (out.waf, out.action) == (waf, action.name) and out.body
        # up to the seconds: Akamai writes the same instant with milliseconds, as its examples do
        assert (iso(NOW + timedelta(hours=24))[:-1] in out.body) == w.end_in_rule
        if out.body.startswith("{"):
            json.loads(out.body)


@ALL
def test_a_complete_target_misses_nothing(waf: str) -> None:
    target = targets()[waf]
    assert validate_target(waf, target) == target
    w = REGISTRY[waf]
    block = deploy_block(
        client="ACME", domain="shop.example", waf=waf, waf_name=w.name, zone="a" * 32 if waf == "cloudflare" else "",
        target=target, action=w.actions[0].name, direct=False, hours=24,
        proposal={"id": "0a1b2c3d", "status": "pending", "rule": {"asn": 64500}, "applied": None, "expires": None},
    )  # fmt: skip
    assert block["missing"] == [] and block["path"]["code"] == f"deploy_path_{waf}"
    assert {x["key"]: x["value"] for x in block["fields"]}.items() >= target.items()


@ALL
def test_the_sheet_shows_the_name_that_is_in_the_rule_and_its_own_position(waf: str) -> None:
    w = REGISTRY[waf]
    block = deploy_block(
        client="ACME", domain="shop.example", waf=waf, waf_name=w.name, zone="", target={},
        action=w.actions[0].name, direct=False, hours=24,
        proposal={"id": "3f2a9c1b", "status": "pending", "rule": {"asn": 64500}},
    )  # fmt: skip
    assert block["order"]["code"] == f"deploy_order_{waf}"
    body = compile_rule(rule(waf), waf, name="oaw-3f2a9c1b", now=NOW).body
    if waf != "cloudflare":  # its body is the expression alone
        assert block["rule_name"] in body


@ALL
def test_a_waf_with_neither_network_nor_fingerprint_says_so_from_the_start(waf: str, tmp_path: Path) -> None:
    source = {"type": "file", "path": "x.jsonl"}
    service = {"waf": waf, "source": source, "paths": ["/login"]}
    cfg = parse_config({"database": str(tmp_path / "t.db"), "services": {"web": service}})
    said = "waf_no_identity" in {x.code for x in cfg.services["web"].limits}  # type: ignore[attr-defined]
    assert said == (not {"asn", "ja4"} & set(REGISTRY[waf].conditions))
    assert said == (waf in ("fastly", "azure_appgw", "f5_bigip"))
