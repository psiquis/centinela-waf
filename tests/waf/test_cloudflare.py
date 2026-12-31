from __future__ import annotations

from datetime import datetime

from oaw.messages import CATALOG
from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from oaw.waf.cloudflare import SPEC
from tests.waf import NOW, rule

TARGET = {"zone_name": "shop.example"}

# https://developers.cloudflare.com/ruleset-engine/rules-language/values/ (escaping of quoted strings)
HOSTILE = 'a"b\\c d.*(x)$ \u00f1'


def test_the_expression() -> None:
    out = compile_rule(rule("cloudflare"), "cloudflare")
    assert out.action == "log"
    assert out.body == (
        f'(cf.bot_management.ja4 eq "{GO}" and ip.src.asnum eq {CENTER[0]} and http.user_agent contains "Chrome/"'
        ' and http.request.method eq "GET" and starts_with(http.request.uri.path, "/api/"))'
    )


def test_quotes_and_backslashes_are_escaped() -> None:
    body = SPEC.compile_rule({"ua": HOSTILE, "path": '/a"b\\'}, "oaw", {"start": NOW}, datetime.max).body
    assert body == (
        '(http.user_agent contains "a\\"b\\\\c d.*(x)$ \u00f1" and starts_with(http.request.uri.path, "/a\\"b\\\\"))'
    )


def test_the_ja4_warning_lists_the_documented_absences() -> None:
    # https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/
    text = CATALOG["warn_cloudflare_ja4_needs_bot_management"]
    for case in ("HTTP", "resumed", "Worker", "skipped"):
        assert case in text


def test_what_each_action_warns_about() -> None:
    codes = {
        a.name: [w.code for w in compile_rule(rule("cloudflare"), "cloudflare", options={"action": a.name}).warnings]
        for a in SPEC.actions
    }
    tail = ["warn_cloudflare_ja4_needs_bot_management", "warn_cloudflare_rule_quota"]
    assert codes == {
        "log": ["warn_cloudflare_log_needs_enterprise", *tail],
        "managed_challenge": ["warn_cloudflare_challenge", "warn_cloudflare_challenge_breaks_api", *tail],
        "block": ["warn_cloudflare_block", *tail],
    }
