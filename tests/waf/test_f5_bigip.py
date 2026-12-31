from __future__ import annotations

from typing import Any

import pytest

from oaw.deploy import validate_target
from oaw.errors import ConfigError
from oaw.model import Rule
from oaw.waf import CompiledRule, compile_rule
from oaw.waf.f5_bigip import SPEC
from tests.waf import NOW

TARGET = {"device": "lb-cluster", "partition": "Common", "virtual_server": "vs_shop_https"}
SAMPLE = Rule.of({"ua": "python-requests/", "method": "POST", "path": "/login"})
ALWAYS = {"warn_f5_bigip_untested", "warn_f5_bigip_attach", "warn_f5_bigip_expiry"}
PARTS = {"warn_f5_bigip_ua", "warn_f5_bigip_method", "warn_f5_bigip_path"}

LOG = """when HTTP_REQUEST {
    # OAW 1234abcd - inactive after 2027-01-01T00:00:00Z
    if { [clock seconds] < 1798761600
         && [HTTP::method] equals {POST}
         && [HTTP::path] starts_with {/login}
         && [HTTP::header value "User-Agent"] contains {python-requests/} } {
        log local0. "oaw-1234abcd match client=[IP::client_addr] host=[HTTP::host]"
    }
}"""
BLOCK = LOG.replace(
    'log local0. "oaw-1234abcd match client=[IP::client_addr] host=[HTTP::host]"',
    'log local0. "oaw-1234abcd blocked client=[IP::client_addr] host=[HTTP::host]"\n'
    "        HTTP::respond 403 content {Forbidden}",
)


def codes(out: CompiledRule) -> set[str]:
    return {w.code for w in out.warnings}  # type: ignore[attr-defined]


def direct(r: dict[str, Any], name: str = "oaw-1234abcd") -> CompiledRule:
    return SPEC.compile_rule(r, name, {"start": NOW}, NOW)


@pytest.mark.parametrize(
    ("action", "body", "own"), [("log", LOG, "warn_f5_bigip_log"), ("block", BLOCK, "warn_f5_bigip_block")]
)
def test_exact_output_for_every_action(action: str, body: str, own: str) -> None:
    out = compile_rule(SAMPLE, "f5_bigip", name="oaw-1234abcd", options={"action": action}, end=NOW)
    assert out.body == body and out.action == action
    assert codes(out) == ALWAYS | PARTS | {own}


def test_log_is_the_default() -> None:
    assert compile_rule(SAMPLE, "f5_bigip").action == "log"


@pytest.mark.parametrize(
    ("value", "word"),
    [
        ('a"b', r'"a\"b"'),
        ("a\\b", r'"a\\b"'),
        ("[HTTP::respond 200]", r'"\[HTTP::respond 200\]"'),
        ("$x", r'"\$x"'),
        ("} } drop {", r'"\} \} drop \{"'),
        (".*+?()|^", '".*+?()|^"'),
        ("two words", "{two words}"),
        ("cañón 漢", '"cañón 漢"'),
        ("a\nb\x00", r'"a\u000ab\u0000"'),
        ("x" * 300, "{" + "x" * 300 + "}"),
    ],
)
def test_hostile_text_is_one_literal_word(value: str, word: str) -> None:
    out = direct({"ua": value})
    line = next(x for x in out.body.splitlines() if "User-Agent" in x)
    assert line == f'         && [HTTP::header value "User-Agent"] contains {word} }} {{'
    assert ("warn_f5_bigip_non_ascii" in codes(out)) == (not value.isascii())


def test_the_name_cannot_inject_code() -> None:
    body = direct({"method": "GET"}, "oaw-x}\n[drop]").body
    assert "oaw-xdrop match" in body and "# OAW xdrop - " in body


@pytest.mark.parametrize("r", [{"asn": 64500}, {"ja4": "t13d1516h2_8daaf6152771_b186095e22b6"}])
def test_asn_and_ja4_cannot_be_expressed(r: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        compile_rule(Rule.of(r | {"path": "/x"}), "f5_bigip")


@pytest.mark.parametrize(
    "target",
    [{"partition": "1bad"}, {"virtual_server": "vs shop"}, {"virtual_server": "v" * 256}, {"device": "a b"}],
)
def test_target_validation(target: dict[str, str]) -> None:
    assert validate_target("f5_bigip", TARGET) == TARGET
    with pytest.raises(ConfigError):
        validate_target("f5_bigip", target)
