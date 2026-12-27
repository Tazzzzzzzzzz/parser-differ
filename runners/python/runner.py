"""Runs Python JWT libraries over the test cases. Protocol: see runners/README.md."""

import json
import sys
import warnings
from importlib.metadata import version

warnings.filterwarnings("ignore")

import jwt as pyjwt
from authlib.jose import JsonWebToken
from joserfc import jwt as joserfc_jwt
from joserfc.jwk import OctKey
from jose import jwt as jose_jwt
from jwcrypto import jwk as jwcrypto_jwk
from jwcrypto import jwt as jwcrypto_jwt
from jwcrypto.common import base64url_encode

job = json.load(sys.stdin)
SECRET, ALG = job["secret"], job["alg"]


def authlib_verify(token):
    claims = JsonWebToken([ALG]).decode(token, SECRET)
    claims.validate()
    return dict(claims)


JOSERFC_KEY = OctKey.import_key(SECRET)


def joserfc_verify(token):
    decoded = joserfc_jwt.decode(token, JOSERFC_KEY, algorithms=[ALG])
    joserfc_jwt.JWTClaimsRegistry().validate(decoded.claims)
    return decoded.claims


JWCRYPTO_KEY = jwcrypto_jwk.JWK(kty="oct", k=base64url_encode(SECRET))


def jwcrypto_verify(token):
    decoded = jwcrypto_jwt.JWT(jwt=token, key=JWCRYPTO_KEY, algs=[ALG], expected_type="JWS")
    return json.loads(decoded.claims)


PARSERS = {
    ("pyjwt", "verify"): lambda t: pyjwt.decode(t, SECRET, algorithms=[ALG]),
    ("python-jose", "verify"): lambda t: jose_jwt.decode(t, SECRET, algorithms=[ALG]),
    ("authlib", "verify"): authlib_verify,
    ("joserfc", "verify"): joserfc_verify,
    ("jwcrypto", "verify"): jwcrypto_verify,
    ("pyjwt", "decode"): lambda t: pyjwt.decode(t, options={"verify_signature": False}),
    ("python-jose", "decode"): jose_jwt.get_unverified_claims,
}


def run(parse, token):
    try:
        return {"ok": True, "claims": json.dumps(parse(token))}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}


json.dump(
    [
        {
            "parser": name,
            "mode": mode,
            "lang": "python",
            "version": version(name),
            "results": {c["id"]: run(parse, c["token"]) for c in job["cases"]},
        }
        for (name, mode), parse in PARSERS.items()
    ],
    sys.stdout,
)
