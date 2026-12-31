from __future__ import annotations

from oaw.simulator import CENTER, GO
from oaw.waf import compile_rule
from tests.waf import rule

TARGET = {"zone_name": "shop.example"}


def test_the_expression() -> None:
    out = compile_rule(rule("cloudflare"), "cloudflare")
    assert out.action == "log"
    assert out.body == (
        f'(cf.bot_management.ja4 eq "{GO}" and ip.src.asnum eq {CENTER[0]} and http.user_agent contains "Chrome/"'
        ' and http.request.method eq "GET" and starts_with(http.request.uri.path, "/api/"))'
    )
