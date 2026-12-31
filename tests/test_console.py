"""The two pages in two languages, the deployment target wherever a proposal is told, and the static demo."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from oaw import __version__, i18n, messages, pages
from oaw.cli import main
from oaw.config import parse_config
from oaw.deploy import deploy_block, filled, lines, validate_target
from oaw.errors import ConfigError
from oaw.model import Rule
from oaw.notifications import Remote
from oaw.service import Core
from oaw.store import APPROVED, EXPIRED, LEGITIMATE, PENDING, Store
from oaw.waf import REGISTRY
from tests.test_server import DATA, SetupSession, demo  # noqa: F401 - "demo" is a fixture
from tests.waf import targets

ROOT = Path(__file__).resolve().parents[1]
PAGES = ROOT / "src" / "oaw"
LOCALES = PAGES / "locales"


def test_both_languages_have_the_same_texts() -> None:
    english, spanish = i18n.catalog("en"), i18n.catalog("es")
    assert len(english) > 1_000
    assert set(english) - set(spanish) == set(), "missing in Spanish"
    assert set(spanish) - set(english) == set(), "missing in English"
    for key, text in english.items():
        other = spanish[key]
        assert type(text) is type(other), key
        if isinstance(text, dict):  # a plural
            assert set(text) == set(other) == {"one", "other"}, key
            pairs = [(text[k], other[k]) for k in text]
        else:
            pairs = [(text, other)]
        for a, b in pairs:
            assert a.strip() and b.strip(), key
            assert set(re.findall(r"\{\w+\}", a)) == set(re.findall(r"\{\w+\}", b)), key


@pytest.mark.parametrize("language", i18n.LANGUAGES)
def test_the_catalog_is_in_order(language: str) -> None:
    """In alphabetical order and without repeated keys: two changes at once rarely touch the same lines."""
    written = (LOCALES / f"{language}.json").read_text(encoding="utf-8")
    tidy = json.dumps(dict(sorted(json.loads(written).items())), indent=2, ensure_ascii=False) + "\n"
    assert written == tidy, "sort the keys, two spaces of indentation, no repeated key"


def test_the_server_texts_are_those_of_the_catalog() -> None:
    english = i18n.catalog("en")
    assert {c: english.get(f"server.{c}") for c in messages.CATALOG} == messages.CATALOG


@pytest.mark.parametrize("name", ["soc", "panel"])
def test_the_pages_carry_the_catalog(name: str) -> None:
    html = pages.page(name)
    assert "__MESSAGES__" not in html and "__STYLE__" not in html and html.count('nonce="NONCE"') == 2
    literal = re.search(r"^const MESSAGES = (\{.*\});$", html, re.M)
    assert literal and "<" not in literal[1]
    assert json.loads(literal[1]) == {x: i18n.catalog(x) for x in i18n.LANGUAGES}


@pytest.mark.parametrize("page", ["soc.html", "panel.html"])
def test_every_text_the_page_asks_for_exists(page: str) -> None:
    source = (PAGES / page).read_text(encoding="utf-8")
    asked = set(re.findall(r'\b(?:t|counted)\("([A-Za-z0-9_.\-]+)"(?=[,)])', source))
    assert len(asked) > 100 and asked - set(i18n.catalog("en")) == set()


@pytest.mark.parametrize("name", ["soc", "panel"])
def test_pages_are_self_contained(name: str) -> None:
    source = pages.page(name)
    assert "innerHTML" not in source and "prompt(" not in source and "alert(" not in source
    assert not re.search(r"<[^>]+\s(on[a-z]+|style)=", source.split("<script")[0])
    assert not re.search(r"<(script|link|img|iframe)[^>]+(src|href)=[\"']?https?:", source)


@pytest.mark.parametrize("name", ["soc", "panel"])
def test_the_style_is_inlined_and_loads_nothing(name: str) -> None:
    parts = [(PAGES / "ui" / f"{x}.css").read_text(encoding="utf-8").rstrip() for x in ("fonts", "base", name)]
    html, all_ = pages.page(name), "\n".join(parts)
    assert f'<style nonce="NONCE">\n{all_}\n</style>' in html and html.count("<style") == 1
    assert "<" not in all_ and "@import" not in all_
    assert re.findall(r"url\((?!\s*[\"']?data:)", all_) == []
    # a variable that nobody defines is silently ignored by the browser
    assert set(re.findall(r"var\((--[\w-]+)\)", all_)) <= set(re.findall(r"(--[\w-]+):", all_))


def test_the_typefaces_carry_their_licence() -> None:
    fonts = (PAGES / "ui" / "fonts.css").read_text(encoding="utf-8")
    assert "SIL Open Font License" in fonts and "Copyright" in fonts
    assert "SIL OPEN FONT LICENSE" in (ROOT / "LICENSES" / "OFL-1.1-IBM-Plex.txt").read_text(encoding="utf-8")


# --- the deployment target -------------------------------------------------------

GOOD = targets()
AWS = GOOD["aws"]


def test_every_waf_has_a_target_and_a_path() -> None:
    assert set(REGISTRY) == set(GOOD)
    for waf, target in GOOD.items():
        assert validate_target(waf, target) == target
        assert f"deploy_path_{waf}" in messages.CATALOG
    assert validate_target("aws", None) == {}
    assert validate_target("aws", {"web_acl": "  "}) == {}


@pytest.mark.parametrize(
    "waf, target",
    [
        ("aws", {"scope": "GLOBAL"}),
        ("aws", {"region": "Ireland"}),
        ("aws", {"zone_name": "shop.example"}),
        ("aws", {"scope": "CLOUDFRONT", "region": "eu-west-1"}),
        ("aws", {"region": "eu-west-1", "arn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/a/b"}),
        ("aws", {"scope": "REGIONAL", "arn": "arn:aws:wafv2:us-east-1:123456789012:global/webacl/a/b"}),
        ("cloudflare", {"zone_name": "not a domain"}),
        ("f5_xc", {"namespace": "Prod Space"}),
        ("akamai", {"security_config": 7}),
        ("akamai", "production"),
    ],
)
def test_bad_targets_are_refused(waf: str, target: Any) -> None:
    with pytest.raises(ConfigError):
        validate_target(waf, target)


def block(waf: str, target: dict[str, str] | None = None, *, direct: bool = False, **proposal: Any) -> dict[str, Any]:
    proposal = {"status": PENDING, "rule": {"asn": 64500}, "applied": None, "expires": None, **proposal}
    action = REGISTRY[waf].actions[0].name
    return deploy_block(
        client="ACME", domain="shop.example", waf=waf, waf_name=REGISTRY[waf].name, zone="", target=target or {},
        action=action, direct=direct, proposal=proposal, hours=24,
    )  # fmt: skip


def test_what_is_missing_is_said_and_not_invented() -> None:
    assert block("cloudflare")["missing"] == ["zone_name", "zone_id"]
    assert block("aws")["missing"] == ["account_id", "web_acl", "scope", "region"]
    assert block("azure_fd")["missing"] == ["subscription", "resource_group", "policy"]
    assert block("azure_fd", GOOD["azure_fd"])["missing"] == []
    assert all(x["value"] == "" for x in block("akamai")["fields"])
    assert filled(block("aws", AWS)) == "account_id=123456789012; web_acl=blog-acl; scope=REGIONAL; region=eu-west-1"
    text = "\n".join(lines(block("aws")))
    assert "Deploy to:" in text and "Not filled in for this service: Account ID, Web ACL, Scope, Region" in text


def test_only_cloudflare_is_ever_created_by_oaw() -> None:
    assert block("cloudflare", direct=True)["how"]["code"] == "deploy_how_direct"
    assert block("cloudflare")["how"]["code"] == "deploy_how_cloudflare"
    assert (
        "against the real Cloudflare API it has been tried once" in block("cloudflare", direct=True)["how"]["message"]
    )
    for waf in ("aws", "azure_fd", "akamai", "f5_xc"):
        assert block(waf)["how"]["code"] == "deploy_how_manual"
    assert block("aws", rule=None)["how"]["code"] == "deploy_how_no_rule"


def test_who_removes_the_rule_and_when() -> None:
    def removal(**more: Any) -> str:
        return str(block("aws", **more)["removal"]["code"])

    by_hand = {"manual": True}
    assert removal() == "deploy_remove_after_approval"
    assert removal(rule=None) == "deploy_remove_no_rule"
    assert removal(status=APPROVED, expires=2_000_000_000) == "deploy_remove_by_hand"
    assert removal(status=LEGITIMATE) == "deploy_remove_closed"
    assert removal(status=EXPIRED, applied=by_hand) == "deploy_remove_now_manual"
    oaw = block("cloudflare", direct=True, status=APPROVED, applied={"id": "x"}, expires=2_000_000_000)
    assert oaw["removal"]["code"] == "deploy_remove_direct"
    gone = block("cloudflare", status=LEGITIMATE, applied={"id": "x"})
    assert gone["removal"]["code"] == "deploy_remove_now_direct"


# --- the same block everywhere ----------------------------------------------------


def proposal_in(m: SetupSession, service: str, rule: dict[str, Any]) -> str:
    db = m.db()
    try:
        tenant = service.partition("/")[0]
        return db.create_proposal(service, 600, "alert_with_rule", "d", Rule.of(rule), dict(DATA), tenant=tenant)
    finally:
        db.close()


def test_the_block_travels_with_the_proposal(demo: SetupSession) -> None:  # noqa: F811
    admin = demo.nav("admin")
    pid = proposal_in(demo, "globex/blog", {"asn": 64500})
    detail = admin.get(f"/api/proposals/{pid}")[1]
    to = detail["deploy_to"]
    assert (to["client"], to["domain"], to["waf_name"]) == ("Globex", "blog.example", "Cloudflare")
    assert {x["key"]: x["value"] for x in to["fields"]}["zone_name"] == "blog.example"
    assert to["how"]["code"] == "deploy_how_cloudflare" and detail["rule"]["body"]
    (row,) = [x for x in admin.get("/api/queue?tenant=globex&per_page=200")[1]["proposals"] if x["id"] == pid]
    assert row["deploy_to"] == to
    status_code, _, body = admin.raw("GET", "/api/report?tenant=globex")
    assert status_code == 200
    (line,) = [x for x in csv.DictReader(io.StringIO(body)) if x["id"] == pid]
    assert line["client"] == "Globex" and line["domain"] == "blog.example" and "blog.example" in line["target"]
    assert line["console_path"] and line["removal"] and line["initial_action"] == "managed_challenge"


def test_the_notifications_carry_the_block() -> None:
    p = {
        "id": "0a1b2c3d", "service": "acme/shop", "tenant": "acme", "window_start": 600, "status": PENDING,
        "decision": "alert_without_rule", "data": dict(DATA), "expires": None, "rule": None, "times": 1,
        "priority": 2, "deploy_to": block("aws", AWS),
    }  # fmt: skip
    for kind in ("slack", "teams", "webhook"):
        channel = Remote({"type": kind, "url_env": "U"}, {"U": "https://hooks.example/x"})
        sent = str(channel._body(p, None))
        assert "blog-acl" in sent, kind


def test_show_prints_the_block(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "oaw.toml"
    path.write_text(
        f'database = "{tmp_path}/a.db"\n[services.web]\nwaf = "akamai"\nsource = {{ type = "file", path = "x" }}\n'
        'target = { security_config = "Production" }\n'
    )
    db = Store(tmp_path / "a.db")
    with db.transaction():
        pid = db.create_proposal("web", 600, "alert_with_rule", "d", Rule.of({"asn": 64500}), dict(DATA))
    db.close()
    assert main(["-c", str(path), "show", pid]) == 0
    out = capsys.readouterr().out
    assert "Deploy to:" in out and "Security configuration: Production" in out
    assert "Not filled in for this service: Configuration ID, Security policy ID" in out


def test_overview_counts_only_what_the_user_sees(demo: SetupSession) -> None:  # noqa: F811
    proposal_in(demo, "acme/shop", {"asn": 64501})
    admin = {x["id"]: x for x in demo.nav("admin").get("/api/overview")[1]["tenants"]}
    assert set(admin) == {"acme", "globex"}
    assert sum(admin["acme"]["pending"].values()) >= 1 and admin["acme"]["oldest_pending"]
    assert admin["acme"]["services"]["total"] == 2
    assert [x["id"] for x in demo.nav("lucia").get("/api/overview")[1]["tenants"]] == ["globex"]
    assert demo.nav().get("/api/overview")[0] == 401


def test_a_connection_says_whether_it_has_been_tried(demo: SetupSession) -> None:  # noqa: F811
    admin = demo.nav("admin")
    path = "/api/tenants/acme/connections"

    def check() -> str:
        (c,) = [x for x in admin.get(path)[1]["connections"] if x["id"] == "cf"]
        return str(c["check"]["state"])

    assert admin.post(f"{path}/cf/test", {})[0] == 200
    assert check() == "verified"
    assert (
        admin.post(f"{path}/cf", {"data": {"pause": 0, "url": admin.get(path)[1]["connections"][0]["data"]["url"]}})[0]
        == 200
    )
    assert check() == "unverified"


# --- the static demo -------------------------------------------------------------


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> str:
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import build_static_demo
    finally:
        sys.path.pop(0)
    out = tmp_path_factory.mktemp("demo") / "index.html"
    build_static_demo.build(out)
    return out.read_text(encoding="utf-8")


def test_the_committed_demo_is_what_the_sources_build(built: str) -> None:
    """Also that it is reproducible: the file in the repository was built at another time and by another process."""
    committed = (ROOT / "docs" / "demo" / "index.html").read_text(encoding="utf-8")
    assert built == committed, "run: python tools/build_static_demo.py"


def test_the_demo_loads_nothing(built: str) -> None:
    assert "innerHTML" not in built
    assert "connect-src 'none'" in built and "default-src 'none'" in built
    assert not re.search(r"<(script|link|img|iframe|source)[^>]+(src|href)=[\"']?(https?:)?//", built)
    assert not re.search(r"@import|url\(\s*[\"']?(https?:)?//|XMLHttpRequest|WebSocket|EventSource|sendBeacon", built)
    assert 'nonce="NONCE"' not in built


def test_the_demo_data_is_made_up(built: str) -> None:
    data = built[built.index("const DEMO_DATA = ") : built.index("window.OAW_STATIC_DEMO")]
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", data))
    assert hosts and all(h.endswith((".example", ".example.com")) for h in hosts), hosts
    assert not re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", data), "an IP address"
    asns = {int(x) for x in re.findall(r'"asn":(\d+)', data)} - {0}
    assert asns and all(64496 <= x <= 64511 or 65536 <= x <= 65551 for x in asns), asns


def test_the_command_says_the_product_name(capsys: pytest.CaptureFixture[str]) -> None:
    for option, expected in (("--version", f"Open Autonomous WAF {__version__}\n"), ("--help", "usage: oaw ")):
        with pytest.raises(SystemExit):
            main([option])
        assert capsys.readouterr().out.startswith(expected)


def test_what_the_engine_wrote_comes_in_the_language_of_the_page(demo: SetupSession) -> None:  # noqa: F811
    pid = proposal_in(demo, "acme/shop", {"asn": 64501})
    admin = demo.nav("admin")
    english, spanish = (admin.get(f"/api/proposals/{pid}", Accept_Language=x)[1] for x in ("en", "es"))
    assert (english["brief"]["language"], spanish["brief"]["language"]) == ("en", "es")
    assert english["headline"] != spanish["headline"] and spanish["headline"] == spanish["brief"]["headline"]
    assert all(english["brief"][k] == spanish["brief"][k] for k in ("verdict", "confidence"))
    rows = admin.get("/api/queue?per_page=200", Accept_Language="es")[1]["proposals"]
    assert spanish["headline"] in [x["headline"] for x in rows]
    # what a browser sends by itself changes nothing, and neither is what a model wrote translated
    assert admin.get(f"/api/proposals/{pid}", Accept_Language="es-ES,es;q=0.9")[1]["brief"] == english["brief"]
    db = demo.db()
    written = {**english["brief"], "source": {"kind": "model", "model": "m", "connection": "c", "provider": "openai"}}
    db.db.execute("UPDATE proposals SET brief=? WHERE id=?", (json.dumps(written), pid))
    db.close()
    assert admin.get(f"/api/proposals/{pid}", Accept_Language="es")[1]["brief"] == written


def test_the_language_of_a_local_installation() -> None:
    services = {"web": {"waf": "aws", "source": {"type": "file", "path": "x"}}}
    assert (
        Core(parse_config({"services": services, "database": ":memory:", "language": "es"}), {}).language_of("") == "es"
    )
    with pytest.raises(ConfigError, match="language"):
        parse_config({"services": services, "language": "fr"})
