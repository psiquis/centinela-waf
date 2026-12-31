# Contributing

    python3 -m venv .venv && . .venv/bin/activate
    pip install --upgrade "pip>=25.1" && pip install -e . --group dev
    ruff check . && ruff format . && mypy && pytest

What helps most right now:

- Results with real traffic, above all when it gets it wrong. Anonymize before sharing anything.
- Rules validated in the console of each WAF.
- New WAFs: see [docs/adding-a-waf.md](docs/adding-a-waf.md).
- New connectors. A source is a class with a `read(since, until)` method that yields the complete window or raises `SourceError`.

If you change a threshold or a signal, include the output of `oaw evaluate` before and after.

Code, comments, messages and documentation are in English; the terms are in [docs/GLOSSARY.md](docs/GLOSSARY.md). Commit messages too.
