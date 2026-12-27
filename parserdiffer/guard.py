"""A strict recogniser for JWTs: one shape, one reading, everything else refused.

This is the LANGSEC answer to parser differentials. Run it before any JWT library, and a token
that two libraries could read differently never reaches either of them. It doesn't check the
signature, the expiry or the audience. The JWT library still does that.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import unicodedata

MAX_LENGTH = 8192
MAX_DEPTH = 16
MAX_SAFE_INT = 2**53 - 1  # above this, parsers that use doubles round

SHAPE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
KEY_HEADERS = ("jwk", "jku", "x5u", "x5c")
TYPES = ("jwt", "at+jwt")

# finding code: (rule family, meaning)
CODES = {
    "claim_duplicate": ("claims", "The same claim name appears twice"),
    "claim_lookalike": ("claims", "A claim name matches another, or a standard one, once case and hidden characters are ignored"),
    "claim_type": ("claims", "A standard claim has the wrong JSON type"),
    "claim_number": ("claims", "A number is too large or not finite, so parsers round it differently"),
    "claim_text": ("claims", "A string has half of a surrogate pair, which some languages replace"),
    "payload_json": ("claims", "The payload is not one strict UTF-8 JSON object"),
    "shape_encoding": ("shape", "A segment is not canonical base64url: padding, spare bits, whitespace or other characters"),
    "shape_segments": ("shape", "The token doesn't have exactly three parts"),
    "shape_json": ("shape", "The token uses JSON serialization instead of the compact form"),
    "shape_size": ("shape", "The token is longer than any normal one"),
    "header_alg": ("header", "alg is missing, none, or not on the allow list"),
    "header_crit": ("header", "crit, b64 or zip asks for an extension signed JWTs don't use"),
    "header_key": ("header", "The header brings its own key or a link to one"),
    "header_type": ("header", "typ or kid has an unexpected value"),
    "header_json": ("header", "The header is not one strict JSON object with unique names"),
}
STANDARD_CLAIMS = ("sub", "iss", "aud", "exp", "nbf", "iat", "jti", "role", "roles", "scope", "scp", "groups")
STANDARD_HEADERS = ("alg", "typ", "kid", "crit", "b64", "zip", *KEY_HEADERS)


class _Object(list):
    """A JSON object kept as (name, value) pairs, so duplicates survive parsing."""


def _refuse(constant):
    raise ValueError(f"{constant} is not JSON")


def _strict_json(raw: bytes) -> _Object:
    text = raw.decode("utf-8")
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark")
    value = json.loads(text, object_pairs_hook=_Object, parse_constant=_refuse)
    if not isinstance(value, _Object):
        raise ValueError("not an object")
    return value


def _fold(name: str) -> str:
    visible = "".join(c for c in name if unicodedata.category(c)[0] != "C")
    return unicodedata.normalize("NFKC", visible).casefold().strip()


def _names(pairs: _Object, standard: tuple[str, ...]) -> tuple[bool, bool]:
    """Return (has duplicates, has look-alikes)."""
    names = [name for name, _ in pairs]
    unique = set(names)
    folded = [_fold(name) for name in unique]
    lookalike = len(set(folded)) != len(folded) or any(
        _fold(name) in standard and name not in standard for name in unique
    )
    hidden = any(unicodedata.category(c) == "Cc" for name in unique for c in name)
    return len(unique) != len(names), lookalike or hidden or "__proto__" in unique


def _walk(value, found: set[str], depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        found.add("payload_json")
    elif isinstance(value, _Object):
        duplicate, lookalike = _names(value, STANDARD_CLAIMS if depth == 0 else ())
        if duplicate:
            found.add("claim_duplicate")
        if lookalike:
            found.add("claim_lookalike")
        for name, item in value:
            _walk(name, found, depth + 1)
            _walk(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _walk(item, found, depth + 1)
    elif isinstance(value, str):
        if any("\ud800" <= c <= "\udfff" for c in value):
            found.add("claim_text")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(value) or abs(value) > MAX_SAFE_INT:
            found.add("claim_number")


def _check_payload(raw: bytes, found: set[str]) -> None:
    try:
        payload = _strict_json(raw)
    except (ValueError, RecursionError):
        found.add("payload_json")
        return
    _walk(payload, found)
    for name, value in payload:
        if name in ("exp", "nbf", "iat"):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                found.add("claim_type")
        elif name in ("sub", "iss", "jti") and not isinstance(value, str):
            found.add("claim_type")
        elif name == "aud" and not (
            (isinstance(value, str) and value)
            or (type(value) is list and value and all(isinstance(a, str) and a for a in value))
        ):
            found.add("claim_type")


def _check_header(raw: bytes, algorithms: tuple[str, ...], found: set[str]) -> None:
    try:
        pairs = _strict_json(raw)
    except (ValueError, RecursionError):
        found.add("header_json")
        return
    if any(_names(pairs, STANDARD_HEADERS)):
        found.add("header_json")
    # Look at every value of a repeated name, because we can't know which one a parser uses.
    algs = [v for k, v in pairs if k == "alg"]
    if not algs or any(not isinstance(a, str) or a not in algorithms for a in algs):
        found.add("header_alg")
    for name, value in pairs:
        if name in ("crit", "b64", "zip"):
            found.add("header_crit")
        elif name in KEY_HEADERS:
            found.add("header_key")
        elif name == "typ" and not (isinstance(value, str) and value.lower() in TYPES):
            found.add("header_type")
        elif name == "kid" and not (isinstance(value, str) and re.fullmatch(r"[\w.:=+-]{1,256}", value, re.ASCII)):
            found.add("header_type")


def _decode(segment: str) -> tuple[bytes, bool]:
    """Decode leniently, and say whether the segment was the canonical spelling."""
    clean = re.sub(r"[^A-Za-z0-9_-]", "", segment.replace("+", "-").replace("/", "_"))
    try:
        raw = base64.urlsafe_b64decode(clean + "=" * (-len(clean) % 4))
    except (binascii.Error, ValueError):
        return b"", False
    return raw, base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == segment


def _from_json(token: str) -> list[str] | None:
    """Turn JSON serialization back into three segments, so its contents get checked too."""
    try:
        outer = json.loads(token)
        inner = outer if "signature" in outer else outer["signatures"][0]
        parts = [inner["protected"], outer["payload"], inner["signature"]]
    except (ValueError, LookupError, TypeError, RecursionError):
        return None
    return parts if all(isinstance(p, str) for p in parts) else None


def inspect(token: str, algorithms: tuple[str, ...] = ("HS256",)) -> dict:
    """Check one token. An empty findings list means it has exactly one reading.

    The result is safe to log. It holds hashes, never the token or its claims.
    """
    found: set[str] = set()
    if len(token) > MAX_LENGTH:
        found.add("shape_size")
    parts = None
    if token.lstrip().startswith("{") and len(token) <= MAX_LENGTH:
        found.add("shape_json")
        parts = _from_json(token)
    elif not SHAPE.fullmatch(token):
        if token.count(".") != 2:
            found.add("shape_segments")
        if re.search(r"[^A-Za-z0-9_.-]", token):
            found.add("shape_encoding")
        if any(not p for p in token.split(".")):
            found.add("shape_segments")
    if parts is None:
        parts = (token.split(".") + ["", "", ""])[:3]

    head, body, sig = decoded = [_decode(p) for p in parts]
    if not all(canonical for _, canonical in decoded):
        found.add("shape_encoding")
    if len(token) <= MAX_LENGTH:
        _check_header(head[0], algorithms, found)
        _check_payload(body[0], found)

    # Two spellings of one token share token_id but not raw_id. That is how a revoked token that
    # was re-spelled to dodge a deny list shows up.
    content = b".".join(hashlib.sha256(raw).digest() for raw, _ in decoded)
    findings = sorted(found)
    return {
        "event": "jwt_guard",
        "verdict": "reject" if findings else "pass",
        "findings": ",".join(findings),
        "families": ",".join(sorted({CODES[c][0] for c in findings})),
        "token_id": hashlib.sha256(content).hexdigest()[:24],
        "raw_id": hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()[:24],
    }
