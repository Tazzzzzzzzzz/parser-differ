"""Hand-written test tokens. Each one probes a single question that parsers may answer differently.

expect
    accept     every parser should take it
    reject     no parser should take it
    ambiguous  the specs leave room, so any disagreement is interesting but nobody is "wrong"

who: what an attacker needs in order to send it
    holder     any valid token of their own; the signature still covers the change
    issuer     influence over what an issuer signs, such as a claim built from user input or a
               less trusted issuer in a federation
    anyone     nothing at all
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from .tokens import FUTURE, PAST, b64, claims, mac, sign, token

RFC4648 = "https://www.rfc-editor.org/rfc/rfc4648"
RFC7515 = "https://www.rfc-editor.org/rfc/rfc7515"
RFC7519 = "https://www.rfc-editor.org/rfc/rfc7519"
RFC7797 = "https://www.rfc-editor.org/rfc/rfc7797"
RFC8259 = "https://www.rfc-editor.org/rfc/rfc8259"
RFC8725 = "https://www.rfc-editor.org/rfc/rfc8725"


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    group: str
    token: str
    expect: str
    who: str = "issuer"
    ref: str = ""
    time: bool = False  # the answer depends on exp or nbf being checked


def _flip_spare_bits(segment: str) -> str:
    """Change bits that base64 decoding throws away. A 32-byte MAC leaves two of them."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return segment[:-1] + alphabet[alphabet.index(segment[-1]) ^ 1]


def corpus() -> list[Case]:
    good = token(claims())
    head, body, sig = good.split(".")
    cases: list[Case] = []

    def add(id, title, tok, expect, **kw):
        cases.append(Case(id, title, group, tok, expect, **kw))

    group = "control"
    add("valid", "Ordinary token", good, "accept", who="holder")
    add("valid-unicode", "Non-ASCII name", token(claims('"name":"Zoë 山田"')), "accept", who="holder")
    add("valid-nested", "Nested claims and arrays",
        token(claims('"realm":{"roles":["a","b"]}')), "accept", who="holder")
    add("valid-at-jwt", "RFC 9068 access token type",
        token(claims(), b'{"alg":"HS256","typ":"at+jwt"}'), "accept", who="holder")
    add("bad-signature", "Payload changed, old signature kept",
        f"{head}.{b64(claims(sub='\"admin\"'))}.{sig}", "reject", who="holder", ref=f"{RFC7515}#section-5.2")
    add("expired", "Expired token", token(claims(exp=str(PAST))), "reject", who="holder",
        ref=f"{RFC7519}#section-4.1.4", time=True)
    hs512 = f'{b64(b"{\"alg\":\"HS512\",\"typ\":\"JWT\"}")}.{body}'
    add("alg-not-allowed", "HS512 token where only HS256 is allowed",
        f"{hs512}.{b64(mac(hs512, digest='sha512'))}", "reject", who="holder", ref=f"{RFC8725}#section-3.1")

    group = "duplicate names"
    dup = f"{RFC7519}#section-4"
    add("dup-sub", "Two sub claims", token(claims('"sub":"admin"')), "ambiguous", ref=dup)
    add("dup-role", "Two role claims", token(claims('"role":"admin"')), "ambiguous", ref=dup)
    add("dup-sub-escaped", "Second sub spelled with a \\u escape",
        token(claims('"\\u0073ub":"admin"')), "ambiguous", ref=dup)
    add("dup-exp", "Expired exp, then a valid one",
        token(claims(f'"exp":{FUTURE}', exp=str(PAST))), "ambiguous", ref=dup, time=True)
    add("dup-nested", "Duplicate name inside a nested object",
        token(claims('"realm":{"role":"user","role":"admin"}')), "ambiguous", ref=dup)
    add("dup-header-alg", "Two alg headers, none then HS256",
        token(claims(), b'{"alg":"none","alg":"HS256"}'), "ambiguous", ref=f"{RFC7515}#section-4")

    group = "look-alike names"
    add("case-sub", "SUB after sub", token(claims('"SUB":"admin"')), "ambiguous", ref=f"{RFC7519}#section-10.1.1")
    add("case-role", "Role after role", token(claims('"Role":"admin"')), "ambiguous", ref=f"{RFC7519}#section-10.1.1")
    add("case-only", "Only SUB, no sub", token(f'{{"SUB":"admin","exp":{FUTURE}}}'.encode()), "ambiguous",
        ref=f"{RFC7519}#section-10.1.1")
    add("fold-sub", "sub spelled with U+017F, which case-folds to s",
        token(claims('"\u017fub":"admin"')), "ambiguous", ref=f"{RFC7519}#section-10.1.1")
    add("nul-name", "Name with a NUL after sub", token(claims('"sub\\u0000":"admin"')), "ambiguous",
        ref=f"{RFC8259}#section-8.3")
    add("proto", "Claim called __proto__", token(claims('"__proto__":{"role":"admin"}')), "ambiguous",
        ref=f"{RFC8259}#section-4")

    group = "numbers"
    num = f"{RFC7519}#section-2"
    add("exp-string-past", "Expired exp sent as a string", token(claims(exp=f'"{PAST}"')), "reject", ref=num, time=True)
    add("exp-string-future", "Valid exp sent as a string", token(claims(exp=f'"{FUTURE}"')), "reject", ref=num, time=True)
    add("exp-null", "exp is null", token(claims(exp="null")), "reject", ref=num, time=True)
    add("exp-true", "exp is true", token(claims(exp="true")), "reject", ref=num, time=True)
    add("exp-array", "Valid exp inside an array", token(claims(exp=f"[{FUTURE}]")), "reject", ref=num, time=True)
    add("exp-zero", "exp is 0", token(claims(exp="0")), "reject", ref=num, time=True)
    add("exp-float", "exp with a fraction", token(claims(exp=f"{FUTURE}.5")), "accept", ref=num, time=True)
    add("exp-exponent", "exp written as 4.0709088e9", token(claims(exp="4.0709088e9")), "accept", ref=num, time=True)
    add("exp-huge", "exp of 1e400, past the range of a double", token(claims(exp="1e400")), "ambiguous",
        ref=f"{RFC8259}#section-6", time=True)
    add("exp-int64", "exp of 2^63", token(claims(exp=str(2**63))), "ambiguous", ref=f"{RFC8259}#section-6", time=True)
    add("exp-nan", "exp is NaN", token(claims(exp="NaN")), "reject", ref=f"{RFC8259}#section-6", time=True)
    add("sub-number", "sub is a number", token(claims(sub="1")), "ambiguous", ref=f"{RFC7519}#section-4.1.2")
    add("big-int", "User id one above 2^53", token(claims('"uid":9007199254740993')), "ambiguous",
        ref=f"{RFC8259}#section-6")

    group = "JSON syntax"
    bad = f"{RFC8259}#section-2"
    add("json-trailing-comma", "Trailing comma", token(claims()[:-1] + b",}"), "reject", ref=bad)
    add("json-comment", "Comment in the payload", token(claims().replace(b",", b"/**/,", 1)), "reject", ref=bad)
    add("json-trailing-data", "Second object after the payload", token(claims() + b'{"sub":"admin"}'), "reject", ref=bad)
    add("json-trailing-nul", "NUL byte after the payload", token(claims() + b"\0"), "reject", ref=bad)
    add("json-bom", "UTF-8 byte order mark first", token(b"\xef\xbb\xbf" + claims()), "ambiguous", ref=f"{RFC8259}#section-8.1")
    add("json-utf16", "Payload encoded as UTF-16", token(claims().decode().encode("utf-16")), "reject",
        ref=f"{RFC7519}#section-7.2")
    add("json-bad-utf8", "Invalid UTF-8 byte in sub", token(b'{"sub":"ali\xffce","exp":%d}' % FUTURE), "reject",
        ref=f"{RFC7519}#section-7.2")
    add("json-overlong", "Overlong UTF-8 encoding of a in sub",
        token(b'{"sub":"\xc1\xa1dmin","exp":%d}' % FUTURE), "reject", ref=f"{RFC7519}#section-7.2")
    add("json-surrogate", "Half of a surrogate pair in sub", token(claims(sub='"admin\\ud800"')), "ambiguous",
        ref=f"{RFC8259}#section-8.2")
    add("json-array", "Payload is an array", token(b'[{"sub":"admin"}]'), "reject", ref=f"{RFC7519}#section-7.2")
    add("json-empty", "Payload is empty", token(b""), "reject", ref=f"{RFC7519}#section-7.2")
    add("json-control", "Raw newline inside a string", token(claims(sub='"ali\nce"')), "reject", ref=f"{RFC8259}#section-7")

    group = "header"
    add("alg-none", "alg none with no signature", f"{b64(b'{\"alg\":\"none\"}')}.{body}.", "reject", who="anyone",
        ref=f"{RFC8725}#section-3.2")
    add("alg-none-case", "alg nOnE with no signature", f"{b64(b'{\"alg\":\"nOnE\"}')}.{body}.", "reject", who="anyone",
        ref=f"{RFC8725}#section-3.2")
    add("alg-lowercase", "alg written hs256", token(claims(), b'{"alg":"hs256"}'), "reject", ref=f"{RFC7515}#section-4.1.1")
    add("alg-missing", "No alg", token(claims(), b'{"typ":"JWT"}'), "reject", ref=f"{RFC7515}#section-4.1.1")
    add("crit-unknown", "crit names an extension nobody knows",
        token(claims(), b'{"alg":"HS256","crit":["x-policy"],"x-policy":"deny"}'), "reject", ref=f"{RFC7515}#section-4.1.11")
    add("crit-empty", "crit is an empty list", token(claims(), b'{"alg":"HS256","crit":[]}'), "ambiguous",
        ref=f"{RFC7515}#section-4.1.11")
    add("crit-string", "crit is a string", token(claims(), b'{"alg":"HS256","crit":"x"}'), "reject",
        ref=f"{RFC7515}#section-4.1.11")
    add("b64-false", "b64 false without crit", token(claims(), b'{"alg":"HS256","b64":false}'), "ambiguous",
        ref=f"{RFC7797}#section-6")
    add("b64-false-crit", "b64 false with crit, payload still encoded",
        token(claims(), b'{"alg":"HS256","b64":false,"crit":["b64"]}'), "reject", ref=f"{RFC7797}#section-7")
    evil = "attacker-chosen-key-attacker-chosen-key-attacker-chosen-key-0000"
    jwk = json.dumps({"alg": "HS256", "jwk": {"kty": "oct", "k": b64(evil.encode())}}).encode()
    embedded = f"{b64(jwk)}.{b64(claims(sub='\"admin\"'))}"
    add("embedded-jwk", "Signed with a key carried in the header", f"{embedded}.{b64(mac(embedded, key=evil))}",
        "reject", who="anyone", ref=f"{RFC7515}#section-4.1.3")

    group = "token aliases"
    alias = f"{RFC7515}#section-5.2"
    add("alias-sig-bits", "Spare bits flipped in the signature", f"{head}.{body}.{_flip_spare_bits(sig)}",
        "ambiguous", who="holder", ref=f"{RFC4648}#section-3.5")
    add("alias-sig-padding", "Padding added to the signature", f"{good}=", "reject", who="holder", ref=f"{RFC7515}#section-2")
    add("alias-sig-newline", "Newline inside the signature", f"{head}.{body}.{sig[:20]}\n{sig[20:]}", "reject",
        who="holder", ref=alias)
    add("alias-sig-junk", "Exclamation mark inside the signature", f"{head}.{body}.{sig[:20]}!{sig[20:]}", "reject",
        who="holder", ref=alias)
    add("alias-trailing-newline", "Newline after the token", good + "\n", "reject", who="holder", ref=alias)
    add("alias-leading-space", "Space before the token", " " + good, "reject", who="holder", ref=alias)
    add("alias-fourth-segment", "Extra segment", good + ".x", "reject", who="holder", ref=alias)
    add("alias-trailing-dot", "Extra dot", good + ".", "reject", who="holder", ref=alias)
    flat = {"protected": head, "payload": body, "signature": sig}
    add("alias-json-flat", "Same token as flattened JSON", json.dumps(flat), "reject", who="holder",
        ref=f"{RFC7519}#section-1")
    general = {"payload": body, "signatures": [{"protected": head, "signature": sig}]}
    add("alias-json-general", "Same token as general JSON", json.dumps(general), "reject", who="holder",
        ref=f"{RFC7519}#section-1")

    group = "signed encoding"
    # A trailing space makes sure the payload doesn't fill its last base64 group.
    loose = claims() + b" " * (1 if len(claims()) % 3 == 0 else 0)
    padding = "=" * (-len(b64(loose)) % 4)
    add("enc-padding", "Payload segment padded, then signed", sign(f"{head}.{b64(loose)}{padding}"), "reject",
        ref=f"{RFC7515}#section-2")
    std = b64(claims('"n":"\u00bf\u00bf\u00be\u00ff??>>"')).replace("-", "+").replace("_", "/")
    add("enc-std-alphabet", "Payload in the + and / alphabet, then signed", sign(f"{head}.{std}"), "reject",
        ref=f"{RFC7515}#section-2")
    add("enc-junk", "Junk character in the payload segment, then signed",
        sign(f"{head}.{body[:8]}!{body[8:]}"), "reject", ref=f"{RFC7515}#section-2")

    assert len({c.id for c in cases}) == len(cases)
    return cases
