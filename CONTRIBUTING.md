# Contributing

    python3 -m venv .venv && . .venv/bin/activate
    pip install --upgrade "pip>=25.1" && pip install -e . --group dev -c constraints.txt
    ruff check . && ruff format . && mypy && pytest

What helps most right now:

- Results with real traffic, above all when it gets it wrong. Anonymize before sharing anything.
- Rules validated in the console of each WAF. [docs/verify-a-waf.md](docs/verify-a-waf.md) has ten-minute steps that touch no traffic for F5 Distributed Cloud, Akamai, Imperva and Azure Front Door.
- New WAFs: see [docs/adding-a-waf.md](docs/adding-a-waf.md).
- New connectors. A source is a class with a `read(since, until)` method that yields the complete window or raises `SourceError`.

If you change a threshold or a signal, include the output of `oaw evaluate` before and after.

Code, comments, messages and documentation are in English; the terms are in [docs/GLOSSARY.md](docs/GLOSSARY.md). Commit messages too.

## First contribution

1. Pick one of the small tasks in [docs/good-first-issues.md](docs/good-first-issues.md) or an issue labelled `good first issue`, or one of these: validate a rule in your WAF, translate the console, improve a page of the docs.
2. Fork, create a branch, run the checks above and open a pull request.
3. Never include real IP addresses, domains of third parties, tokens or raw logs.

If you change `src/oaw/soc.html`, `src/oaw/ui/`, the locales or the version, rebuild the static demo with `python tools/build_static_demo.py`: a test checks that `docs/demo/index.html` is current. If you change what the product does, update the page of `docs/` that describes it and add a line to `CHANGELOG.md`. The landing page exists twice: `README.md` and `docs/README.es.md`.

Contributions are accepted under the [Apache 2.0](LICENSE) license of the project. There is no contributor agreement to sign.

Questions and ideas are welcome as issues, in English or Spanish: [SUPPORT.md](SUPPORT.md) says where each thing goes. See the [roadmap](ROADMAP.md), the [architecture](docs/architecture.md) and the [code of conduct](CODE_OF_CONDUCT.md).
