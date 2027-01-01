"""The drawer of a phone has to be visible in the moment it is opened, or its first link cannot take the focus."""

from pathlib import Path

CSS = (Path(__file__).resolve().parents[1] / "src" / "oaw" / "ui" / "base.css").read_text(encoding="utf-8")


def test_the_open_drawer_does_not_wait_to_be_visible():
    rule = next(line for line in CSS.splitlines() if line.strip().startswith(".shell[data-drawer=open] .nav{"))
    assert "transition:transform .16s ease;" in rule
