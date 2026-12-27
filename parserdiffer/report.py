"""Markdown report and terminal summary."""

from __future__ import annotations

from collections import Counter

from .corpus import Case
from .guard import inspect
from .harness import MEANING, SEVERITY, Finding, Parser, distinct
from .tokens import ALG


def _cell(text: str) -> str:
    """Keep odd characters from fuzzed input out of the table and the terminal."""
    safe = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
    return safe.replace("|", "\\|").replace("`", "'")


def guard_gaps(findings: list[Finding]) -> list[Finding]:
    """Disagreements above low severity that the strict checker would let through."""
    return [f for f in findings if f.severity != "low" and inspect(f.case.token, (ALG,))["verdict"] == "pass"]


def summary(cases: list[Case], parsers: list[Parser], findings: list[Finding]) -> str:
    kinds = Counter(f.kind for f in findings)
    patterns = Counter(f.kind for f in distinct(findings))
    gaps = Counter(f.kind for f in guard_gaps(findings))
    verifiers = sum(p.mode == "verify" for p in parsers)
    lines = [f"{len(cases)} tokens, {verifiers} verifiers, {len(parsers) - verifiers} unverified decoders", ""]
    lines.append(f"{'severity':<10}{'kind':<14}{'tokens':>7}{'patterns':>10}{'past guard':>12}")
    for kind, severity in SEVERITY.items():
        if kinds[kind]:
            gap = "-" if severity == "low" else gaps[kind]
            lines.append(f"{severity:<10}{kind:<14}{kinds[kind]:>7}{patterns[kind]:>10}{gap:>12}")
    return "\n".join(lines)


def _matrix(cases: list[Case], parsers: list[Parser]) -> list[str]:
    verifiers = [p for p in parsers if p.mode == "verify"]
    lines = ["| Token | Specs say | " + " | ".join(p.name for p in verifiers) + " | Guard |",
             "|---|---|" + "---|" * (len(verifiers) + 1)]
    for case in cases:
        row = []
        for p in verifiers:
            if case.time and not p.checks_time:
                row.append("n/a")
            else:
                row.append("yes" if p.readings[case.id].ok else "-")
        verdict = inspect(case.token, (ALG,))["findings"].replace(",", ", ") or "pass"
        lines.append(f"| `{case.id}` {_cell(case.title)} | {case.expect} | {' | '.join(row)} | {verdict} |")
    return lines


def markdown(cases: list[Case], parsers: list[Parser], findings: list[Finding], skipped: dict[str, str]) -> str:
    out = ["# Parser differential report", "", "```", summary(cases, parsers, findings), "```", ""]
    out += ["| Parser | Language | Version | Mode |", "|---|---|---|---|"]
    out += [f"| {p.name} | {p.lang} | {p.version} | {p.mode} |" for p in parsers]
    if skipped:
        out += ["", "Skipped: " + "; ".join(f"{lang} ({why})" for lang, why in skipped.items())]

    written = [c for c in cases if c.group != "fuzz"]
    if written:
        out += ["", "## Who accepts what", "", "`yes` means the verifier accepted the token.", ""]
        out += _matrix(written, parsers)

    out += ["", "## Disagreements", "", "One example of each pattern, worst first."]
    shown = distinct(findings)
    for kind, severity in SEVERITY.items():
        group = [f for f in shown if f.kind == kind]
        if not group:
            continue
        out += ["", f"### {severity}: {kind}", "", f"{MEANING[kind]}.", ""]
        for f in group:
            ref = f" ([spec]({f.case.ref}))" if f.case.ref else ""
            out.append(f"- `{f.case.id}` {_cell(f.case.title)}: {f.detail}{ref}")
            out += [f"  - `{_cell(label[:200])}`: {', '.join(names) or 'none'}" for label, names in f.groups.items()]
    return "\n".join(out) + "\n"
