"""The documentation points at files and headings that exist, and the two landing pages keep one structure."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from oaw.waf import REGISTRY

ROOT = Path(__file__).resolve().parent.parent


def test_every_relative_link_of_the_documentation_resolves() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "check_links.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_no_image_is_left_without_a_page_that_shows_it() -> None:
    pages = "".join(p.read_text(encoding="utf-8") for p in [ROOT / "README.md", *(ROOT / "docs").rglob("*.md")])
    images = [p for p in (ROOT / "docs").rglob("*") if p.suffix in (".png", ".webp", ".svg", ".jpg", ".gif")]
    assert images and [p.name for p in images if p.name not in pages] == []


def test_both_landing_pages_list_every_waf_and_have_the_same_sections() -> None:
    english = (ROOT / "README.md").read_text(encoding="utf-8")
    spanish = (ROOT / "docs" / "README.es.md").read_text(encoding="utf-8")
    for waf in REGISTRY:
        assert f"docs/waf/{waf}.md" in english and f"(waf/{waf}.md)" in spanish, waf
    assert len(re.findall(r"^## ", english, re.M)) == len(re.findall(r"^## ", spanish, re.M))
    assert not re.search(r"[;—«»]", spanish), "the Spanish page uses no semicolons, long dashes or angle quotes"
