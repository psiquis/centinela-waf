# Contributing

    python3 -m venv .venv && . .venv/bin/activate
    pip install --upgrade "pip>=25.1" && pip install -e . --group dev -c constraints.txt
    ruff check . && ruff format . && mypy && pytest -n auto

`python tools/ci_local.py` runs what continuous integration runs, with the same commands; `--with wheel,audit,compose` adds the slower jobs. What each job checks is in [docs/testing-and-limits.md](docs/testing-and-limits.md#what-continuous-integration-runs). Code scanning (CodeQL) runs through the default setup of the repository in GitHub: do not add a workflow for it.

Tests run in parallel and on busy machines, so a test may not depend on how long something takes:

- No assertion on seconds of the wall clock. Stop the clock of the program (the `clock` fixture of `tests/conftest.py`) and move it yourself, or make the other side wait for an event and check the order in which things happened.
- For "this is fast", compare two sizes of input, in processor time (`processor_seconds` in `tests/test_security_round1.py`).
- A known gap is `@pytest.mark.xfail(strict=True, reason="gap: ...")` on the one case that fails, never on a whole parametrized list. The day the gap is closed the test fails until the mark is removed.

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

Questions go to [Discussions](https://github.com/psiquis/open-autonomous-waf/discussions) and bugs and ideas to issues, in English or Spanish: [SUPPORT.md](SUPPORT.md) says where each thing goes. See the [roadmap](ROADMAP.md), the [architecture](docs/architecture.md) and the [code of conduct](CODE_OF_CONDUCT.md).
