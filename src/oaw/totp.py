"""Time-based one-time passwords (RFC 6238, SHA-1, 6 digits, 30 seconds), with the standard library.

Only the arithmetic lives here: where the secret is kept and when a code is asked for belongs to ``auth``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote, urlencode

STEP = 30
DIGITS = 6
SECRET_BYTES = 20  # the size of a SHA-1 block output, what RFC 4226 recommends
RECOVERY_CODES = 10


def new_secret() -> str:
    """A new secret in base32 without padding, as authenticator apps expect it."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    text = secret.replace(" ", "").upper()
    return base64.b32decode(text + "=" * (-len(text) % 8))


def counter_at(now: float) -> int:
    return int(now) // STEP


def code(secret: str, counter: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**DIGITS).zfill(DIGITS)


def verify(secret: str, given: str, now: float, *, last_used: int = -1, drift: int = 1) -> int | None:
    """The counter the code belongs to, or None. ``last_used`` is the counter of the last code accepted for this
    secret: that one and every earlier one are refused, so a code seen over a shoulder cannot be used again.

    ``drift`` steps before and after are accepted for clocks that are not exact. Every candidate is compared,
    in constant time, whether or not one has matched already.
    """
    text = given.replace(" ", "")
    if len(text) != DIGITS or not text.isascii() or not text.isdigit():
        return None
    current, found = counter_at(now), None
    for counter in range(current - drift, current + drift + 1):
        same = hmac.compare_digest(code(secret, counter), text)
        if same and counter > last_used and found is None:
            found = counter
    return found


def provisioning_uri(secret: str, user: str, issuer: str = "Open Autonomous WAF") -> str:
    """What the QR code of the enrolment carries."""
    label = quote(f"{issuer}:{user}", safe="")
    query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": DIGITS, "period": STEP})
    return f"otpauth://totp/{label}?{query}"


def new_recovery_codes(n: int = RECOVERY_CODES) -> list[str]:
    """Single-use codes for whoever loses the device: 50 bits each, in two groups that are easy to type."""
    out = []
    for _ in range(n):
        text = base64.b32encode(secrets.token_bytes(7)).decode().rstrip("=").lower()[:10]
        out.append(f"{text[:5]}-{text[5:]}")
    return out
