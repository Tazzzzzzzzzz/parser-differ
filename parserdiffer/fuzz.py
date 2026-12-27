"""A small, seeded fuzzer that stacks one to three structural changes on a valid token.

Random bytes rarely get past the signature check, so changes are made to the JSON and the
encoding first and the result is signed afterwards.
"""

from __future__ import annotations

import random

from .corpus import Case
from .tokens import FUTURE, PAST, b64, sign

NAMES = ["sub", "role", "exp", "nbf", "iss", "aud", "iat"]
VALUES = ['"admin"', '"alice"', "null", "true", "0", "-1", str(FUTURE), str(PAST), f'"{FUTURE}"', "1e400",
          "[]", "{}", '["admin"]', '"\\ud800"', '""', "9007199254740993", '{"a":1,"a":2}', "1.0", "-0"]
HEADER_EXTRAS = ['"typ":"JWT"', '"typ":null', '"typ":1', '"crit":[]', '"crit":["exp"]', '"b64":true', '"kid":"../x"',
                 '"kid":0', '"zip":"DEF"', '"cty":"JWT"', '"alg":"HS256"', '"ALG":"none"', '"x\\u0000":1']


def _spell(rng: random.Random, name: str) -> str:
    """The same name, maybe spelled in a way some parsers fold back to it."""
    how = rng.randrange(6)
    if how == 0:
        return name.upper()
    if how == 1:
        return name.capitalize()
    if how == 2:
        i = rng.randrange(len(name))
        return f"{name[:i]}\\u{ord(name[i]):04x}{name[i + 1:]}"
    if how == 3:
        return name.replace("s", "\u017f", 1)
    return name


def _mutate(rng: random.Random) -> tuple[str, str]:
    members = ['"sub":"alice"', '"role":"user"', f'"exp":{FUTURE}']
    header = ['"alg":"HS256"']
    prefix, suffix, wrap, notes = b"", b"", None, []

    for _ in range(rng.randint(1, 3)):
        kind = rng.choice(["member", "member", "member", "replace", "header", "junk", "encoding"])
        if kind == "member":
            new = f'"{_spell(rng, rng.choice(NAMES))}":{rng.choice(VALUES)}'
            members.insert(rng.randint(0, len(members)), new)
            notes.append(f"add {new}")
        elif kind == "replace":
            i = rng.randrange(len(members))
            members[i] = f'{members[i].split(":")[0]}:{rng.choice(VALUES)}'
            notes.append(f"set {members[i]}")
        elif kind == "header":
            new = rng.choice(HEADER_EXTRAS)
            header.insert(rng.randint(0, len(header)), new)
            notes.append(f"header {new}")
        elif kind == "junk":
            junk = rng.choice([b" ", b"\n", b"\0", b"\xef\xbb\xbf", b"\xff", b"\x0b", b"\xc2\xa0", b","])
            if rng.random() < 0.5:
                prefix = junk
            else:
                suffix = junk
            notes.append(f"junk {junk!r}")
        else:
            wrap = rng.choice(["=", "\n", " ", "!", "%3D"])
            notes.append(f"payload segment + {wrap!r}")

    payload = prefix + ("{" + ",".join(members) + "}").encode() + suffix
    signing_input = f"{b64(('{' + ','.join(header) + '}').encode())}.{b64(payload)}{wrap or ''}"
    return sign(signing_input), "; ".join(notes)


def fuzz(count: int, seed: int) -> list[Case]:
    rng = random.Random(seed)
    seen, cases = set(), []
    while len(cases) < count:
        tok, notes = _mutate(rng)
        if tok not in seen:
            seen.add(tok)
            # Nobody has judged these, so only disagreements count, never "should have rejected".
            cases.append(Case(f"fuzz-{seed}-{len(cases)}", notes, "fuzz", tok, "ambiguous", time=True))
    return cases
