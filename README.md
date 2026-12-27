# parser-differ

**Give 15 JWT libraries the same token and see which ones disagree about what it says.**

A signed token can still mean two things. If your gateway reads `alice` and the service behind it
reads `admin`, nobody broke the signature. The attack lives in the gap between two parsers. This
is the "weird machine" idea from [LANGSEC](https://langsec.org/): every parser is a machine, the
input is its program, and two parsers for one format are two different machines.

This project does three things:

1. **Finds the gaps.** Runs real JWT libraries in Python, Node, Go, Ruby and PHP over 67
   hand-written tokens, plus as many generated ones as you ask for, and ranks every disagreement.
2. **Closes them.** A strict checker that accepts only tokens with one possible reading.
3. **Detects them.** Sigma, KQL and Rapid7 LEQL rules for tokens that try to use a gap.

It only compares outputs on your own machine. Every token is signed with a published test key.

## The clearest example

```json
{"sub": "alice", "role": "user", "exp": 4070908800, "SUB": "admin"}
```

Fourteen of the fifteen verifier setups say this is `alice`. A Go service that reads claims into a
struct, which is the usual way to do it, says `admin`. Go's `encoding/json`
[matches struct fields without regard to case](https://blog.trailofbits.com/2025/06/17/unexpected-security-footguns-in-gos-parsers/),
and the last match wins. RFC 7519 says claim names are case sensitive.

An attacker still needs a signed token like that. Two common ways to get one are an issuer that
copies user-supplied fields into claims, and a less trusted issuer in a federation.

## Results

`parser-differ run --fuzz 5000`, all five languages:

```
5067 tokens, 15 verifiers, 8 unverified decoders

severity  kind           tokens  patterns  past guard
critical  identity          467        74           0
high      wrong-accept       22        14           0
high      view               25        11           0
medium    split            3739       191          44
low       value             232        65           -
```

- **past guard** counts the disagreements the strict checker let through. None are critical or high.
- The medium ones it lets through are normal tokens where libraries have different policies. For
  example, some refuse any token with an `aud` claim until you tell them which audience to expect.
- With the algorithm pinned, every library refused `alg: none`, changed payloads and keys embedded in the header. The
  classic attacks are fixed. The gaps are in what happens around them.

Run it yourself for the full table of which library accepts what. A yes there is not
automatically a vulnerability: many are lenient defaults that only matter next to a stricter
parser. If you find something new, report it to the maintainers before you publish it.

### What the severities mean

| Severity | Kind | Meaning |
|---|---|---|
| critical | `identity` | Two verifiers accept the token but read a different user, role, issuer or audience |
| high | `wrong-accept` | A verifier accepts a token the specs say to reject |
| high | `view` | Code that reads claims without verifying them sees a different identity from the verifier |
| medium | `split` | Some accept, some reject, and the specs allow either |
| low | `interop`, `value` | A good token is refused, or some other claim is read differently |

They rank how bad the disagreement would be if both parsers sat in one request path. They are not
CVSS scores.

## Tech used

Python 3.11+ standard library for the harness, checker and rules. Each language has a small runner
around its real libraries, with versions pinned:

| Language | Libraries |
|---|---|
| Python | PyJWT, python-jose, Authlib, joserfc, jwcrypto |
| Node | jsonwebtoken, jose, fast-jwt, jwt-decode |
| Go | golang-jwt (map and struct claims), go-jose, lestrrat-go/jwx |
| Ruby | ruby-jwt, json-jwt |
| PHP | firebase/php-jwt |

```mermaid
flowchart LR
    C[Hand-written tokens] --> R
    F[Seeded fuzzer] --> R
    R[Same token to every library] --> D[Compare readings]
    D --> P[Ranked report]
    C --> G[Strict checker]
    F --> G
    G --> P
    G --> S[SIEM events and rules]
```

## How to run

```bash
git clone https://github.com/Tazzzzzzzzzz/parser-differ
cd parser-differ
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

parser-differ setup              # installs the JWT libraries for each language you have
parser-differ run                # hand-written tokens only
parser-differ run --fuzz 5000    # plus 5,000 generated ones
pytest -q
```

You don't need all five languages. Any that are missing are skipped and named in the output.
Everything goes to `results/report.md`. The same `--seed` always gives the same tokens.

## The strict checker

Put it in front of your JWT library. It refuses anything with more than one reading and leaves
the signature, expiry and audience to the library.

```python
from parserdiffer.guard import inspect

result = inspect(token, algorithms=("RS256",))
if result["verdict"] == "reject":
    ...  # log result, return 401
```

Or check tokens from a file, one per line:

```bash
parser-differ check tokens.txt --alg RS256 --source api-gateway
```

```json
{"time": "2026-12-27T17:00:00+00:00", "source": "api-gateway", "event": "jwt_guard",
 "verdict": "reject", "findings": "claim_lookalike", "families": "claims",
 "token_id": "5b0c...", "raw_id": "e41f..."}
```

Start by logging only, because a strict check can refuse tokens from a sloppy but honest issuer.

### Why there are two ids

Many libraries accept the same token written in a slightly different way, such as with extra
padding on the signature. Anyone holding a token can do that without the key. If your logout or
revocation list stores the token's text or its hash, the re-spelled copy isn't on the list. PyJWT
fixed one form of this in 2.14.0
([CVE-2026-102269](https://advisories.gitlab.com/pypi/pyjwt/CVE-2026-102269/)).

`raw_id` hashes the text and `token_id` hashes the decoded bytes. One `token_id` with several
`raw_id` values means someone is re-spelling a token. The better fix is to revoke by `jti`.

## Detection rules

| Rule | Catches | Needs the checker? |
|---|---|---|
| `jwt_ambiguous_claims` | Duplicate or look-alike claim names, wrong types, broken JSON | Yes |
| `jwt_header_tampering` | `alg` none or not allowed, `crit`, embedded keys | Yes |
| `jwt_respelled_token` | Padding, spare bits, whitespace, extra parts, JSON serialization | Yes |
| `jwt_token_alias` | One token seen in several spellings, a sign of revocation bypass | Yes |
| `jwt_alg_none_in_url` | Unsigned tokens in URLs | No, plain web logs |

Each comes as Sigma, KQL and LEQL in [`rules/`](rules). They are generated by `parser-differ rules`.
The KQL expects the checker's events in a custom table called `JwtGuard_CL`.

The Sigma rules are parsed in CI and the simple ones are tested against real checker output. The
KQL and LEQL haven't been run in a live workspace yet.

## Security notes

- Checker output holds hashes, never tokens or claims. `results/` and `*.jsonl` are in `.gitignore`.
- Real tokens are credentials. Don't paste live ones into files you keep.
- The test key is public. Never use it for anything else.
- `setup` installs third-party packages. Use a virtual environment or a container.
- Not covered: RS256 to HS256 key confusion, encrypted tokens (JWE), and Java, .NET and Rust.
- A finding depends on versions and settings. Each verifier here pins the algorithm and otherwise
  uses its defaults, so your configuration may be stricter.

## Mapping

- MITRE ATT&CK: T1550.001 Application Access Token, T1606 Forge Web Credentials, T1190 Exploit
  Public-Facing Application
- CWE-436 Interpretation Conflict, CWE-180 Validate Before Canonicalize
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) JSON Web Token Best Current Practices

## Related work

[jwt-differential-fuzzer](https://github.com/zionboggan/jwt-differential-fuzzer) compares whether
five JWT libraries accept a token. This project adds what they read from it, more languages, a
checker and detection rules.
