"""What continuous integration runs, on this machine and with the same commands as ``.github/workflows/ci.yml``.

    python tools/ci_local.py                       # style, types and tests: the "tests" job
    python tools/ci_local.py --with wheel,audit    # and the wheel in a clean environment, and its dependencies
    python tools/ci_local.py --with compose        # and the server of compose.yaml (needs Docker)
    python tools/ci_local.py --only tests -- -k totp   # one step, with more arguments for pytest

It needs the development environment of CONTRIBUTING.md. The steps run in order and it stops at the first that
fails. Not run here: the job against a real OpenSearch (``OPENSEARCH_URL=... pytest -m integration``) and the
code scanning, which GitHub runs through the default setup of the repository.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", ".github/compose.smoke.yaml", "--profile", "soc"]
ALWAYS, EXTRA = ("lint", "types", "tests"), ("wheel", "audit", "compose")


def run(*order: str, cwd: Path = ROOT, stdin: Path | None = None) -> None:
    print(f"\n$ {' '.join(order)}", flush=True)
    given = stdin.read_bytes() if stdin else None
    code = subprocess.run(order, cwd=cwd, input=given, check=False).returncode  # noqa: S603
    if code:
        raise SystemExit(f"\n{order[0]} failed ({code})")


def python(*order: str) -> None:
    run(sys.executable, "-m", *order)


def lint(_: list[str]) -> None:
    python("ruff", "check", ".")
    python("ruff", "format", "--check", ".")


def types(_: list[str]) -> None:
    python("mypy")


def tests(more: list[str]) -> None:
    python("pytest", "-n", "auto", "--cov=oaw", "--cov-report=term", "--cov-fail-under=90", *more)


def _clean_wheel(folder: Path) -> Path:
    """The wheel, built and installed in an environment of its own. Returns the interpreter of that environment."""
    python("pip", "install", "--quiet", "build")
    python("build", "--wheel", "--outdir", str(folder / "dist"))
    python("venv", str(folder / "clean"))
    interpreter = folder / "clean" / "bin" / "python"
    wheel = next((folder / "dist").glob("*.whl"))
    run(str(interpreter), "-m", "pip", "install", "--quiet", "-c", "constraints.txt", str(wheel))
    return interpreter


def wheel(_: list[str]) -> None:
    with tempfile.TemporaryDirectory() as d:
        interpreter = _clean_wheel(Path(d))
        shutil.copy(ROOT / "tools" / "wheel_smoke.py", d)
        run(str(interpreter), "wheel_smoke.py", cwd=Path(d))  # from outside the repository
        run(str(interpreter), "-m", "oaw", "demo", cwd=Path(d))


def audit(_: list[str]) -> None:
    with tempfile.TemporaryDirectory() as d:
        interpreter, installed = _clean_wheel(Path(d)), Path(d) / "installed.txt"
        order = [str(interpreter), "-m", "pip", "freeze", "--exclude", "open-autonomous-waf", "--exclude", "pip"]
        installed.write_bytes(subprocess.run(order, check=True, capture_output=True).stdout)  # noqa: S603
        print(installed.read_text(), end="")
        python("pip", "install", "--quiet", "pip-audit>=2.9,<3")
        python("pip_audit", "--requirement", str(installed), "--no-deps", "--disable-pip", "--strict")


def compose(_: list[str]) -> None:
    made = not (ROOT / "soc.toml").exists()
    if made:
        shutil.copy(ROOT / "examples" / "soc.toml", ROOT / "soc.toml")
    try:
        run(*COMPOSE, "build", "server")
        run(*COMPOSE, "up", "-d", "server")
        run(*COMPOSE, "exec", "-T", "server", "python", "-", stdin=ROOT / "tools" / "compose_probe.py")
    finally:
        subprocess.run([*COMPOSE, "down", "--volumes", "--timeout", "80"], cwd=ROOT, check=False)  # noqa: S603
        if made:
            (ROOT / "soc.toml").unlink()


STEPS = {"lint": lint, "types": types, "tests": tests, "wheel": wheel, "audit": audit, "compose": compose}


def main() -> None:
    p = argparse.ArgumentParser(description="What CI runs, here.")
    p.add_argument("--with", dest="extra", default="", metavar="STEPS", help=f"also these: {','.join(EXTRA)}")
    p.add_argument("--only", default="", metavar="STEPS", help=f"only these, among {','.join(STEPS)}")
    p.add_argument("pytest", nargs="*", help="after --, more arguments for pytest")
    a = p.parse_args()
    chosen = a.only.split(",") if a.only else [*ALWAYS, *filter(None, a.extra.split(","))]
    if unknown := [s for s in chosen if s not in STEPS]:
        p.error(f"unknown step: {', '.join(unknown)}")
    took = []
    for step in chosen:
        start = time.monotonic()
        STEPS[step](a.pytest)
        took.append(f"{step} {time.monotonic() - start:.0f} s")
    print(f"\nAll of it passed: {', '.join(took)}.")


if __name__ == "__main__":
    main()
