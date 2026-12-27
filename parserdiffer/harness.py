"""Runs every parser over every case and works out where they disagree."""

from __future__ import annotations

import importlib.util
import json
import math
import os
import shutil
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .corpus import Case
from .tokens import ALG, SECRET

ROOT = Path(__file__).resolve().parent.parent / "runners"
TIMEOUT = 300
ENV = {**os.environ, "BUNDLE_PATH": "vendor/bundle"}

# language: (program it needs, install command, run command, path that proves it is installed)
RUNNERS = {
    "python": (sys.executable, [sys.executable, "-m", "pip", "install", "-q", "-r", "requirements.txt"],
               [sys.executable, "runner.py"], None),
    "node": ("node", ["npm", "ci", "--ignore-scripts"], ["node", "runner.js"], "node_modules"),
    "go": ("go", ["go", "mod", "download"], ["go", "run", "."], None),
    "ruby": ("bundle", ["bundle", "install"], ["bundle", "exec", "ruby", "runner.rb"], "vendor/bundle"),
    "php": ("php", ["composer", "install", "--no-interaction"], ["php", "runner.php"], "vendor/autoload.php"),
}

# Claims that decide who you are and what you can do.
IDENTITY = ("sub", "role", "iss", "aud", "scope")

SEVERITY = {
    "identity": "critical",
    "wrong-accept": "high",
    "view": "high",
    "split": "medium",
    "interop": "low",
    "value": "low",
}
MEANING = {
    "identity": "Two verifiers accept the token but read a different user, role, issuer or audience",
    "wrong-accept": "A verifier accepts a token the specs say to reject",
    "view": "Code that reads claims without verifying sees a different identity from the verifier",
    "split": "Some verifiers accept and some reject, and the specs allow either",
    "interop": "A verifier rejects a token the specs say is fine",
    "value": "Verifiers accept but read some other claim differently",
}


class RunnerError(Exception):
    pass


@dataclass(frozen=True)
class Reading:
    """What one parser made of one token."""

    ok: bool
    claims: object = None
    error: str = ""


@dataclass
class Parser:
    name: str
    mode: str
    lang: str
    version: str
    checks_time: bool  # False when the library leaves exp and nbf to the application
    typed: bool  # True when claims land in a struct, which drops the ones it has no field for
    readings: dict[str, Reading]


@dataclass
class Finding:
    case: Case
    kind: str
    detail: str
    groups: dict[str, list[str]] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return SEVERITY[self.kind]


def available() -> dict[str, str]:
    """Language to problem. An empty string means it can run."""
    status = {}
    for lang, (program, _, _, proof) in RUNNERS.items():
        if not shutil.which(program):
            status[lang] = f"{program} is not installed"
        elif (proof and not (ROOT / lang / proof).exists()) or (
            lang == "python" and not importlib.util.find_spec("joserfc")
        ):
            status[lang] = "libraries missing, run: parser-differ setup"
        else:
            status[lang] = ""
    return status


def _command(command: list[str]) -> list[str]:
    # On Windows npm, bundle and composer are .cmd or .bat files, which need their full path.
    return [shutil.which(command[0]) or command[0], *command[1:]]


def setup() -> dict[str, str]:
    """Install the libraries for every language that is present. Returns language to problem."""
    status = {}
    for lang, (program, install, _, _) in RUNNERS.items():
        missing = next((p for p in (program, install[0]) if not shutil.which(p)), None)
        if missing:
            status[lang] = f"skipped, {missing} is not installed"
            continue
        done = subprocess.run(_command(install), cwd=ROOT / lang, env=ENV, capture_output=True,
                              text=True, encoding="utf-8", errors="replace")
        status[lang] = "" if done.returncode == 0 else f"failed: {(done.stderr or done.stdout).strip()[-400:]}"
    return status


def _plain(value):
    """Undo differences that come from re-encoding the claims, not from reading the token."""
    if isinstance(value, float):
        if not math.isfinite(value):
            return None  # JavaScript can only write Infinity and NaN as null
        return int(value) if value.is_integer() else value
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _run_one(lang: str, job: str) -> list[Parser]:
    try:
        done = subprocess.run(_command(RUNNERS[lang][2]), cwd=ROOT / lang, env=ENV, input=job,
                              capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RunnerError(f"the {lang} runner took longer than {TIMEOUT}s") from None
    if done.returncode != 0:
        raise RunnerError(f"the {lang} runner failed: {done.stderr.strip()[-600:]}")
    parsers = []
    for p in json.loads(done.stdout):
        readings = {}
        for case_id, r in p["results"].items():
            claims = _plain(json.loads(r["claims"])) if r["ok"] else None
            readings[case_id] = Reading(r["ok"], claims, r.get("error", ""))
        parsers.append(Parser(p["parser"], p["mode"], lang, p["version"], p.get("checks_time", True),
                              p.get("typed", False), readings))
    return parsers


def run(cases: list[Case], langs: list[str]) -> list[Parser]:
    job = json.dumps({"secret": SECRET, "alg": ALG, "cases": [{"id": c.id, "token": c.token} for c in cases]})
    with ThreadPoolExecutor(max_workers=max(len(langs), 1)) as pool:
        parsers = [p for group in pool.map(lambda lang: _run_one(lang, job), langs) for p in group]
    for p in parsers:
        missing = [c.id for c in cases if c.id not in p.readings]
        if missing:
            raise RunnerError(f"{p.name} gave no answer for {missing[:3]}")
    return parsers


def _show(value) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def _identity(claims) -> str:
    if not isinstance(claims, dict):
        return _show({})  # an application asking for claims["sub"] gets nothing
    # Typed languages can't tell an empty value from a missing one, so treat them alike.
    found = {k: claims[k] for k in IDENTITY if claims.get(k) not in (None, "", [])}
    if isinstance(found.get("aud"), str):
        found["aud"] = [found["aud"]]  # RFC 7519 gives both forms the same meaning
    return _show(found)


def _group(parsers: list[Parser], case: Case, key) -> dict[str, list[str]]:
    groups = defaultdict(list)
    for p in parsers:
        groups[key(p.readings[case.id])].append(p.name)
    return dict(groups)


def compare(case: Case, parsers: list[Parser]) -> list[Finding]:
    verifiers = [p for p in parsers if p.mode == "verify" and (p.checks_time or not case.time)]
    decoders = [p for p in parsers if p.mode == "decode"]
    accepted = [p for p in verifiers if p.readings[case.id].ok]
    rejected = [p for p in verifiers if not p.readings[case.id].ok]
    findings = []
    split = {"accept": [p.name for p in accepted], "reject": [p.name for p in rejected]}

    if case.expect == "reject" and accepted:
        findings.append(Finding(case, "wrong-accept", f"accepted by {len(accepted)} of {len(verifiers)}", split))
    elif accepted and rejected:
        kind = "interop" if case.expect == "accept" else "split"
        findings.append(Finding(case, kind, f"{len(accepted)} accept, {len(rejected)} reject", split))
    elif case.expect == "accept" and rejected:
        findings.append(Finding(case, "interop", "rejected by all", split))

    identities = _group(accepted, case, lambda r: _identity(r.claims))
    if len(identities) > 1:
        findings.append(Finding(case, "identity", f"{len(identities)} different identities", identities))
    else:
        values = _group([p for p in accepted if not p.typed], case, lambda r: _show(r.claims))
        if len(values) > 1:
            findings.append(Finding(case, "value", f"{len(values)} different readings", values))

    views = _group([p for p in decoders if p.readings[case.id].ok], case, lambda r: _identity(r.claims))
    # When the verifiers already disagree, that finding covers it.
    if len(identities) == 1 and set(views) - set(identities):
        groups = {f"verified {k}": v for k, v in identities.items()}
        groups |= {f"unverified {k}": v for k, v in views.items()}
        findings.append(Finding(case, "view", "unverified reading differs from a verified one", groups))
    return findings


def analyse(cases: list[Case], parsers: list[Parser]) -> list[Finding]:
    order = ["critical", "high", "medium", "low"]
    findings = [f for case in cases for f in compare(case, parsers)]
    return sorted(findings, key=lambda f: order.index(f.severity))


def distinct(findings: list[Finding]) -> list[Finding]:
    """Keep the first of each pattern: same kind, and the same parsers on the same sides."""
    seen, out = set(), []
    for f in findings:
        pattern = (f.kind, frozenset(frozenset(names) for names in f.groups.values()))
        if pattern not in seen:
            seen.add(pattern)
            out.append(f)
    return out
