import base64
from urllib.parse import parse_qs, urlsplit

import pytest

from oaw import totp

# RFC 6238, appendix B: the SHA-1 secret is the ASCII text "12345678901234567890"; its 8 digit values, cut to 6
RFC = base64.b32encode(b"12345678901234567890").decode()
VECTORS = [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"),
           (2000000000, "279037"), (20000000000, "353130")]  # fmt: skip


@pytest.mark.parametrize(("when", "expected"), VECTORS)
def test_the_vectors_of_the_rfc(when: int, expected: str) -> None:
    assert totp.code(RFC, totp.counter_at(when)) == expected
    assert totp.verify(RFC, expected, when) == when // 30


def test_a_code_is_accepted_one_step_away_and_no_further() -> None:
    now = 1_800_000_000
    assert totp.verify(RFC, totp.code(RFC, totp.counter_at(now - 30)), now) == totp.counter_at(now) - 1
    assert totp.verify(RFC, totp.code(RFC, totp.counter_at(now + 30)), now) == totp.counter_at(now) + 1
    assert totp.verify(RFC, totp.code(RFC, totp.counter_at(now - 60)), now) is None
    assert totp.verify(RFC, totp.code(RFC, totp.counter_at(now + 60)), now) is None


def test_a_code_cannot_be_used_twice() -> None:
    now = 1_800_000_000
    given = totp.code(RFC, totp.counter_at(now))
    used = totp.verify(RFC, given, now)
    assert used is not None
    assert totp.verify(RFC, given, now, last_used=used) is None
    earlier = totp.code(RFC, used - 1)
    assert totp.verify(RFC, earlier, now, last_used=used) is None
    assert totp.verify(RFC, totp.code(RFC, used + 1), now + 30, last_used=used) == used + 1


@pytest.mark.parametrize("given", ["", "12345", "1234567", "abcdef", "12 34 5", "١٢٣٤٥٦", "-12345"])
def test_what_is_not_six_digits_is_refused(given: str) -> None:
    assert totp.verify(RFC, given, 59) is None


def test_spaces_typed_by_the_person_do_not_matter() -> None:
    assert totp.verify(RFC, "287 082", 59) == 1


def test_a_new_secret_and_its_uri() -> None:
    a, b = totp.new_secret(), totp.new_secret()
    assert a != b and len(a) == 32 and "=" not in a
    assert totp.verify(a, totp.code(a, 5), 5 * 30) == 5
    uri = urlsplit(totp.provisioning_uri(a, "ana"))
    assert (uri.scheme, uri.netloc, uri.path) == ("otpauth", "totp", "/Open%20Autonomous%20WAF%3Aana")
    q = parse_qs(uri.query)
    assert q == {
        "secret": [a],
        "issuer": ["Open Autonomous WAF"],
        "algorithm": ["SHA1"],
        "digits": ["6"],
        "period": ["30"],
    }


def test_recovery_codes() -> None:
    codes = totp.new_recovery_codes()
    assert len(codes) == len(set(codes)) == 10
    assert all(len(c) == 11 and c[5] == "-" and c.replace("-", "").isalnum() for c in codes)
