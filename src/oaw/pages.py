"""Puts together the two pages, ``soc.html`` and ``panel.html``: each is served as one document with nothing outside.

``__MESSAGES__`` is replaced with the texts of ``locales`` in every language. The nonce of the content policy is
left as ``NONCE``, for whoever serves the page.
"""

from __future__ import annotations

import json
from importlib import resources

from oaw.i18n import LANGUAGES, catalog


def messages_json() -> str:
    """The texts as a JavaScript literal that cannot close the script it goes in."""
    text = json.dumps({x: catalog(x) for x in LANGUAGES}, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def page(name: str) -> str:
    """The page ``name`` ("soc" or "panel"), complete except for the nonce."""
    html = resources.files("oaw").joinpath(f"{name}.html").read_text(encoding="utf-8")
    return html.replace("__MESSAGES__", messages_json(), 1)
