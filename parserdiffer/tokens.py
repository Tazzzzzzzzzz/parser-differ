"""Builds raw tokens byte by byte, so they can be wrong in ways a JWT library won't produce."""

from __future__ import annotations

import base64
import hashlib
import hmac

# A published test key. It signs nothing outside this harness.
SECRET = "parser-differ-test-key-do-not-use-anywhere-real-0123456789abcdef"
ALG = "HS256"
FUTURE = 4070908800  # 2099-01-01
PAST = 978307200  # 2001-01-01

HEADER = b'{"alg":"HS256","typ":"JWT"}'


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def mac(signing_input: str, key: str = SECRET, digest: str = "sha256") -> bytes:
    return hmac.new(key.encode(), signing_input.encode("utf-8", "surrogatepass"), digest).digest()


def sign(signing_input: str) -> str:
    return f"{signing_input}.{b64(mac(signing_input))}"


def token(payload: bytes, header: bytes = HEADER) -> str:
    return sign(f"{b64(header)}.{b64(payload)}")


def claims(extra: str = "", sub: str = '"alice"', exp: str = str(FUTURE)) -> bytes:
    """A normal payload, with optional extra raw JSON members at the end."""
    return f'{{"sub":{sub},"role":"user","exp":{exp}{"," + extra if extra else ""}}}'.encode()
