"""The vendor pages, the tables and the volunteer guide say what the compilers do."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from oaw.model import Rule
from oaw.waf import REGISTRY, compile_rule

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
NAMES = {"ja4": "JA4", "asn": "ASN", "ua": "User-Agent", "method": "method", "path": "path"}
A = Rule.of({"asn": 64500, "ua": "python-requests/", "method": "POST"})
VERIFY_NOW = datetime(2027, 1, 15, 9, 0, tzinfo=UTC)  # the dates printed in docs/verify-a-waf.md


def read(*parts: str) -> str:
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


def blocks(text: str, language: str = "") -> list[str]:
    """The fenced blocks of that language (no language: the plain ones)."""
    out, inside = [], None
    for line in text.splitlines():
        if line.startswith("```"):
            if inside is None:
                inside = (line[3:], [])
            else:
                if inside[0] == language:
                    out.append("\n".join(inside[1]))
                inside = None
        elif inside is not None:
            inside[1].append(line)
    return out


def reduced(waf: str, rule: Rule = A) -> Rule:
    return Rule.of({c: v for c, v in rule.as_dict().items() if c in REGISTRY[waf].conditions})


@pytest.mark.parametrize("waf", list(REGISTRY))
def test_every_vendor_page_lists_its_sources(waf: str) -> None:
    page = read("docs", "waf", f"{waf}.md")
    assert "\n## Documentation\n" not in page
    sources = page.split("\n## Sources\n")[1].split("\n## ")[0]
    assert re.search(r"^- https://\S+", sources, re.M), waf


def test_the_configuration_table_is_what_the_registry_declares() -> None:
    table = read("docs", "configuration.md").split("## WAFs: what OAW does with each")[1].split("\n## ")[0]
    rows = {m[1]: (m[2], m[3]) for m in re.finditer(r"^\|[^|]+\| `(\w+)` \| ([^|]+) \| `(\w+)`[^|]*\|", table, re.M)}
    assert set(rows) == set(REGISTRY)
    for waf, w in REGISTRY.items():
        conditions, action = rows[waf]
        assert conditions.strip().split(" (")[0] == ", ".join(NAMES[c] for c in w.conditions), waf
        assert action == w.actions[0].name, waf


def test_the_landing_pages_bound_what_cloud_armor_and_f5_express() -> None:
    english, spanish = read("README.md"), read("docs", "README.es.md")
    assert "| Full on global backend policies |" in english
    assert "| Completa en políticas de backend globales |" in spanish
    for page in (english, spanish):
        assert "verify-a-waf.md" in page


@pytest.mark.parametrize(
    ("waf", "rule"),
    [
        ("imperva", A),
        ("gcp_armor", Rule.of({"asn": 64500, "ua": "python-requests/", "method": "POST", "path": "/login"})),
    ],
)
def test_the_example_of_the_page_is_what_the_compiler_emits(waf: str, rule: Rule) -> None:
    page = read("docs", "waf", f"{waf}.md")
    assert compile_rule(reduced(waf, rule), waf).expression in [b.strip() for b in blocks(page)]


def test_the_imperva_page_shows_no_clause_the_compiler_cannot_write() -> None:
    generated = read("docs", "waf", "imperva.md").split("## What is generated")[1].split("\n## ")[0]
    assert "User-Agent" not in generated and "URL" not in generated


def test_the_stale_statements_are_gone() -> None:
    f5, akamai, azure = (read("docs", "waf", f"{x}.md") for x in ("f5_xc", "akamai", "azure_fd"))
    assert "could not be read" not in f5 and "field name is unknown" not in f5
    assert "log_rule_evaluation" in f5 and "challenge_action" in f5
    assert "reference/condition-values" not in akamai and "condition-type-values" in akamai
    assert "Nor is the tier that CAPTCHA needs" not in azure and "captcha-challenge" in azure
    assert "client list that you create" not in read("docs", "configuration.md")


@pytest.mark.parametrize("waf", ["f5_xc", "akamai", "imperva"])
def test_the_volunteer_guide_prints_the_rule_the_compiler_emits(waf: str) -> None:
    guide = read("docs", "verify-a-waf.md")
    section = guide.split(f"<!-- {waf} -->")[1].split("<!-- ")[0]
    out = compile_rule(reduced(waf), waf, name="oaw-verify", now=VERIFY_NOW)
    if waf == "imperva":
        assert out.expression in [b.strip() for b in blocks(section)]
    else:
        assert json.loads(out.body) in [json.loads(b) for b in blocks(section, "json")]
    assert f"'{waf}'" in section  # the command that prints a fresh one


def test_the_volunteer_guide_is_linked_from_where_a_volunteer_arrives() -> None:
    guide = read("docs", "verify-a-waf.md")
    for waf in ("f5_xc", "akamai", "imperva", "azure_fd"):
        assert f"<!-- {waf} -->" in guide and f"waf/{waf}.md" in guide
    assert "waf_verification.yml" in guide
    assert "docs/verify-a-waf.md" in read("CONTRIBUTING.md")
    assert "docs/verify-a-waf.md" in read(".github", "ISSUE_TEMPLATE", "waf_verification.yml")
    assert "verify-a-waf.md" in read("docs", "good-first-issues.md")
