"""Puts together the two pages, ``soc.html`` and ``panel.html``: each is served as one document with nothing outside.

- ``__STYLE__`` is replaced with ``ui/fonts.css`` (the typefaces as data, under their own licence), ``ui/base.css``
  and then the style of the page, ``ui/soc.css`` or ``ui/panel.css``.
- ``__MESSAGES__``, with the texts of ``locales`` in every language.

The nonce of the content policy is left as ``NONCE``, for whoever serves the page.
"""

from __future__ import annotations

import json
from importlib import resources

from oaw.i18n import LANGUAGES, catalog


def messages_json() -> str:
    """The texts as a JavaScript literal that cannot close the script it goes in."""
    text = json.dumps({x: catalog(x) for x in LANGUAGES}, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def style(name: str) -> str:
    """The style of a page: typefaces, what both share and then its own, which wins at the same specificity."""
    return "\n".join(_read(f"ui/{part}.css").rstrip() for part in ("fonts", "base", name))


def page(name: str) -> str:
    """The page ``name`` ("soc" or "panel"), complete except for the nonce."""
    return _read(f"{name}.html").replace("__STYLE__", style(name), 1).replace("__MESSAGES__", messages_json(), 1)


def _read(path: str) -> str:
    return resources.files("oaw").joinpath(*path.split("/")).read_text(encoding="utf-8")
