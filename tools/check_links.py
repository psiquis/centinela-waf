"""Checks that every relative link and image of the Markdown files points at something that exists.

For a link with an anchor into another Markdown file, also that a heading of that file produces it.
Usage: python tools/check_links.py [files...]   (default: every *.md of the repository)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML = re.compile(r"""(?:src|href)=["']([^"']+)["']""")
FENCE = re.compile(r"^(```|~~~)")


def anchors(path: Path) -> set[str]:
    """The anchors GitHub gives to the headings of a file."""
    out: set[str] = set()
    fenced = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line.strip()):
            fenced = not fenced
        if fenced or not line.startswith("#"):
            continue
        title = re.sub(r"[`*_]|\[([^\]]*)\]\([^)]*\)", r"\1", line.lstrip("#").strip())
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n, unique = 1, slug
        while unique in out:
            unique, n = f"{slug}-{n}", n + 1
        out.add(unique)
    return out


def links(path: Path) -> list[str]:
    found, fenced = [], False
    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line.strip()):
            fenced = not fenced
            continue
        if not fenced:
            line = re.sub(r"`[^`]*`", "", line)
            found += LINK.findall(line) + HTML.findall(line)
    return found


def problems(path: Path) -> list[str]:
    out = []
    for target in links(path):
        if re.match(r"[a-z][a-z0-9+.-]*:", target):  # http, https, mailto
            continue
        file_part, _, anchor = target.partition("#")
        where = (path.parent / file_part).resolve() if file_part else path
        if not where.exists():
            out.append(f"{path.relative_to(ROOT)}: {target}: no such file")
        elif anchor and where.suffix == ".md" and anchor.lower() not in anchors(where):
            out.append(f"{path.relative_to(ROOT)}: {target}: no such heading")
    return out


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(x).resolve() for x in argv]
    else:
        skipped = {".git", ".venv", "venv", "node_modules", "build", "dist"}
        files = sorted(p for p in ROOT.rglob("*.md") if not skipped & set(p.relative_to(ROOT).parts))
    found = [p for f in files for p in problems(f)]
    print("\n".join(found) if found else f"{len(files)} files, every relative link resolves")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
