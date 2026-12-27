import json

import pytest

from parserdiffer.corpus import corpus
from parserdiffer.guard import CODES, inspect
from parserdiffer.tokens import HEADER, b64, claims, token

CASES = {c.id: c for c in corpus()}
# These have one clear reading. Turning them down is the JWT library's job.
LIBRARY_JOB = {"bad-signature", "expired", "exp-zero"}


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
def test_refuses_everything_but_clean_tokens(case):
    clean = case.expect == "accept" or case.id in LIBRARY_JOB
    result = inspect(case.token)
    assert result["verdict"] == ("pass" if clean else "reject"), result


def test_every_code_is_reachable():
    seen = {code for c in CASES.values() for code in inspect(c.token)["findings"].split(",") if code}
    extra = [token(claims(), b'{"alg":"HS256","typ":"x"}'), token(claims(f'"x":"{"a" * 9000}"'))]
    seen |= {code for t in extra for code in inspect(t)["findings"].split(",")}
    assert seen == set(CODES)


def test_output_never_holds_the_token():
    for case in CASES.values():
        text = json.dumps(inspect(case.token))
        assert "admin" not in text and "alice" not in text and b64(HEADER) not in text


@pytest.mark.parametrize("name", [
    "alias-sig-bits", "alias-sig-padding", "alias-sig-newline", "alias-sig-junk", "alias-trailing-newline",
    "alias-leading-space", "alias-json-flat", "alias-json-general",
])
def test_respelled_tokens_share_an_id(name):
    original, respelled = inspect(CASES["valid"].token), inspect(CASES[name].token)
    assert respelled["raw_id"] != original["raw_id"]
    if name != "alias-sig-bits" and name != "alias-sig-junk":
        assert respelled["token_id"] == original["token_id"]


def test_spare_bits_share_an_id():
    assert inspect(CASES["alias-sig-bits"].token)["token_id"] == inspect(CASES["valid"].token)["token_id"]


def test_hostile_input_does_not_crash():
    deep = token(b'{"a":' + b"[" * 3000 + b"]" * 3000 + b"}")
    for tok in ["", ".", "..", "...", "{", '{"payload":1}', '{"signatures":[]}', "\ud800.a.b", "a.b.c", deep,
                "[" * 100_000, "{" * 100_000, token(b'{"a":' + b"9" * 5000 + b"}")]:
        assert inspect(tok)["verdict"] == "reject"
