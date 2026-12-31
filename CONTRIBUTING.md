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

## First contribution

1. Pick an issue labelled `good first issue`, or one of these: validate a rule in your WAF, translate the console, improve a page of the docs.
2. Fork, create a branch, run the checks above and open a pull request.
3. Never include real IP addresses, domains of third parties, tokens or raw logs.

Questions and ideas are welcome as issues, in English or Spanish. See the [roadmap](ROADMAP.md) and the [code of conduct](CODE_OF_CONDUCT.md).
