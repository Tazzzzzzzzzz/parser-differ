"""Detection rules, generated from the guard's finding codes so the two can't drift apart."""

from __future__ import annotations

import itertools
import uuid
from pathlib import Path

from .guard import CODES
from .tokens import b64

AUTHOR = "Tazzzzzzzzzz"
DATE = "2026-12-27"
NAMESPACE = uuid.UUID("0c5a8f0e-5d0b-4d0e-9a55-7c1f7f0a2b61")
NOTE = "Generated from parserdiffer/rules.py; do not edit by hand."


def alg_none_prefixes() -> list[str]:
    """How a header that starts with alg none looks in base64, in every upper and lower case mix.

    Only the characters fixed by the known bytes are kept, so whatever follows doesn't matter.
    """
    templates = ('{"alg":"%s', '{"alg": "%s', '{"typ":"JWT","alg":"%s', '{"typ": "JWT", "alg": "%s')
    prefixes = []
    for template in templates:
        for letters in itertools.product("nN", "oO", "nN", "eE"):
            raw = (template % "".join(letters)).encode()
            prefixes.append(b64(raw)[: len(raw) * 8 // 6])
    return prefixes


def _sigma(title, description, logsource, detection, level, tags, false_positives) -> str:
    return f"""title: {title}
id: {uuid.uuid5(NAMESPACE, title)}
status: experimental
description: |
    {description}
    {NOTE}
references:
    - https://www.rfc-editor.org/rfc/rfc8725
author: {AUTHOR}
date: {DATE}
tags:
{chr(10).join(f'    - {t}' for t in tags)}
logsource:
{logsource}
detection:
{detection}
    condition: selection
falsepositives:
    - {false_positives}
level: {level}
"""


GUARD_SOURCE = "    product: parser-differ\n    service: jwt_guard"

FAMILY_RULES = {
    "claims": (
        "jwt_ambiguous_claims", "JWT With Claims That Parsers Read Differently",
        "The payload has duplicate or look-alike names, bad types or broken JSON, so two services\n"
        "    can read a different user or role from one signed token.",
        "high", ["attack.privilege-escalation", "attack.t1190"],
        "An issuer with a buggy token template. Fix the issuer, because the risk is the same",
    ),
    "header": (
        "jwt_header_tampering", "JWT Header Tampering",
        "The header asks for no algorithm, one that isn't allowed, an unknown extension, or its own key.",
        "high", ["attack.credential-access", "attack.t1606"],
        "Tokens from an issuer whose algorithm is missing from the guard's allow list",
    ),
    "shape": (
        "jwt_respelled_token", "JWT Not in Its Normal Form",
        "The token has padding, spare bits, whitespace, extra parts or JSON serialization. Any holder\n"
        "    can re-spell a token this way without the key, which gets past deny lists that match raw text.",
        "medium", ["attack.defense-evasion", "attack.t1550.001"],
        "Clients that copy tokens with stray whitespace",
    ),
}


def build() -> dict[str, str]:
    """Return {relative path: content}."""
    files = {}
    for family, (name, title, description, level, tags, fps) in FAMILY_RULES.items():
        codes = "\n".join(f"//   {code}: {meaning}" for code, (f, meaning) in CODES.items() if f == family)
        files[f"sigma/{name}.yml"] = _sigma(
            title, description, GUARD_SOURCE,
            f"    selection:\n        event: jwt_guard\n        families|contains: {family}", level, tags, fps)
        files[f"kql/{name}.kql"] = f"""// {title}
// {NOTE}
// Expects the output of `parser-differ check` in a custom table called JwtGuard_CL.
{codes}
JwtGuard_CL
| where event == "jwt_guard" and families has "{family}"
| summarize Tokens = dcount(token_id), Requests = count(), Findings = make_set(findings),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by source
| sort by Requests desc
"""
        files[f"leql/{name}.leql"] = f"where(event=jwt_guard AND families=/{family}/)\n"

    title = "One JWT Seen in Several Spellings"
    base = _sigma(
        "JWT Guard Event", "Base rule for the correlation below. It doesn't alert by itself.", GUARD_SOURCE,
        "    selection:\n        event: jwt_guard", "informational", ["attack.defense-evasion"], "Not an alert")
    base = base.replace("status: experimental", "name: jwt_guard_event\nstatus: experimental", 1)
    files["sigma/jwt_token_alias.yml"] = f"""{base}---
title: {title}
id: {uuid.uuid5(NAMESPACE, title)}
status: experimental
description: |
    The same decoded token arrived as different text. Someone may be replaying a revoked token.
    {NOTE}
author: {AUTHOR}
date: {DATE}
tags:
    - attack.defense-evasion
    - attack.t1550.001
correlation:
    type: value_count
    rules:
        - jwt_guard_event
    group-by:
        - token_id
    timespan: 1d
    condition:
        field: raw_id
        gte: 2
falsepositives:
    - A client that sometimes adds whitespace
level: high
"""
    files["kql/jwt_token_alias.kql"] = f"""// {title}
// {NOTE}
// The same decoded token arrived as different text. Someone may be replaying a revoked token.
JwtGuard_CL
| where event == "jwt_guard"
| summarize Spellings = dcount(raw_id), Requests = count(), Sources = make_set(source),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by token_id
| where Spellings > 1
| sort by Spellings desc
"""
    files["leql/jwt_token_alias.leql"] = (
        "where(event=jwt_guard) groupby(token_id) calculate(unique:raw_id) having(unique:raw_id>1)\n")

    title = "Unsigned JWT in a URL"
    pattern = f"(?:{'|'.join(alg_none_prefixes())})"
    files["sigma/jwt_alg_none_in_url.yml"] = _sigma(
        title, "A URL carries a JWT whose header asks for alg none. Works on plain web logs, without the guard.",
        "    category: webserver", f"    selection:\n        cs-uri-query|re: '{pattern}'",
        "high", ["attack.credential-access", "attack.t1606", "attack.t1190"],
        "OpenID Connect request objects, which may be unsigned, and your own scanners")
    files["kql/jwt_alg_none_in_url.kql"] = f"""// {title}
// {NOTE}
// Works on plain web logs, without the guard. Base64 is case sensitive, so the pattern is too.
let unsigned = @'{pattern}';
W3CIISLog
| where csUriQuery matches regex unsigned
| summarize Requests = count(), Paths = make_set(csUriStem), Accepted = countif(scStatus startswith "2"),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by cIP, csUserAgent, sSiteName
| sort by Accepted desc, Requests desc
"""
    files["leql/jwt_alg_none_in_url.leql"] = f"where(url_query=/{pattern}/)\n"
    return files


def write(out: Path) -> list[Path]:
    written = []
    for name, content in build().items():
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written
