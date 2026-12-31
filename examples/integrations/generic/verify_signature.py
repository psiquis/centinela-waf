#!/usr/bin/env python3
"""Checks the signature of an Open Autonomous WAF webhook. Standard library only.

    OAW_WEBHOOK_KEY=... python verify_signature.py --date "$X_OAW_DATE" --signature "$X_OAW_SIGNATURE" body.json
    ... | python verify_signature.py --date ... --signature ...          (body on standard input)

Exit status: 0 the body is authentic and recent, 1 it is not, 2 it could not be checked (no key, bad arguments).
The body must be the bytes received, untouched: a body parsed and written again does not verify.
The key is read from the environment and never from the command line, where other users of the machine can see it.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import sys
import time
from pathlib import Path

MAX_AGE = 300  # seconds: older than this is taken as a replay


def verify(
    key: bytes, date: str, signature: str, body: bytes, max_age: int = MAX_AGE, now: float | None = None
) -> bool:
    """True only for a body signed with ``key`` at most ``max_age`` seconds away from this clock. Never with an empty
    key: a signature made with nothing proves nothing."""
    if not key or not (date.isascii() and date.isdigit() and len(date) <= 12):
        return False
    if abs((time.time() if now is None else now) - int(date)) > max_age:
        return False
    expected = "sha256=" + hmac.new(key, date.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), signature.encode())


def main(argv: list[str] | None = None) -> int:
    q = argparse.ArgumentParser(description="Verifies X-OAW-Signature over a webhook body.")
    q.add_argument("body", nargs="?", help="file with the body as received; standard input if omitted")
    q.add_argument("--date", required=True, help="value of the X-OAW-Date header")
    q.add_argument("--signature", required=True, help="value of the X-OAW-Signature header")
    q.add_argument("--key-env", default="OAW_WEBHOOK_KEY", help="environment variable holding the signing key")
    q.add_argument("--max-age", type=int, default=MAX_AGE, help="seconds a signature stays good (default 300)")
    a = q.parse_args(argv)
    key = os.environ.get(a.key_env, "").encode()
    if not key:
        print(f"the environment variable {a.key_env} is empty", file=sys.stderr)
        return 2
    body = Path(a.body).read_bytes() if a.body else sys.stdin.buffer.read()
    if verify(key, a.date, a.signature, body, a.max_age):
        print("signature ok")
        return 0
    print("signature not valid, or older than --max-age", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
