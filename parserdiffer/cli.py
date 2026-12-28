from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import guard, harness, report, rules
from .corpus import corpus
from .fuzz import fuzz


def _positive(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def cmd_setup(args) -> int:
    print("Installing the JWT libraries for each language you have. This can take a few minutes.")
    status = harness.setup()
    for lang, problem in status.items():
        print(f"  {lang:<8}{problem or 'ready'}")
    return 1 if any(p.startswith("failed") for p in status.values()) else 0


def cmd_run(args) -> int:
    status = harness.available()
    if args.langs:
        langs = args.langs.split(",")
        problems = [f"{lang}: {status.get(lang, 'unknown language')}" for lang in langs if status.get(lang, "?")]
        if problems:
            print("Can't run " + "; ".join(problems), file=sys.stderr)
            return 2
        skipped = {}
    else:
        langs = [lang for lang, problem in status.items() if not problem]
        skipped = {lang: problem for lang, problem in status.items() if problem}
    if not langs:
        print("No JWT libraries are installed yet. Run: parser-differ setup", file=sys.stderr)
        return 2

    cases = ([] if args.fuzz_only else corpus()) + fuzz(args.fuzz, args.seed)
    if not cases:
        print("Nothing to run. Give --fuzz a number.", file=sys.stderr)
        return 2
    try:
        parsers = harness.run(cases, langs)
    except harness.RunnerError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    findings = harness.analyse(cases, parsers)

    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / "report.md"
    path.write_text(report.markdown(cases, parsers, findings, skipped), encoding="utf-8")
    print(report.summary(cases, parsers, findings))
    for lang, why in skipped.items():
        print(f"\nskipped {lang}: {why}")
    print(f"\nFull report: {path}")
    return 0


def cmd_check(args) -> int:
    algorithms = tuple(args.alg.split(","))
    # Read a pipe the same way as a file. Plain sys.stdin can stop at the first byte that is
    # not UTF-8, so one bad token would hide every token after it.
    source = args.file or sys.stdin.fileno()
    stream = open(source, encoding="utf-8", errors="surrogateescape", newline="\n", closefd=bool(args.file))
    rejected = False
    with stream:
        for line in stream:
            # Only the line ending goes. Any other stray character is what we're looking for.
            token = line.removesuffix("\n").removesuffix("\r")
            if not token:
                continue
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            result = guard.inspect(token, algorithms)
            rejected |= result["verdict"] == "reject"
            print(json.dumps({"time": now, "source": args.source, **result}))
    return 1 if rejected else 0


def cmd_rules(args) -> int:
    for path in rules.write(args.out):
        print(path)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="parser-differ", description="Find where JWT libraries disagree.")
    sub = parser.add_subparsers(required=True)

    p = sub.add_parser("setup", help="install the JWT libraries for each language you have")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("run", help="run every library over the test tokens and report disagreements")
    p.add_argument("--fuzz", type=_positive, default=0, metavar="N", help="add N generated tokens")
    p.add_argument("--fuzz-only", action="store_true", help="leave out the hand-written tokens")
    p.add_argument("--seed", type=int, default=1, help="same seed, same tokens (default 1)")
    p.add_argument("--langs", help="comma-separated, for example python,go (default: all that are set up)")
    p.add_argument("--out", type=Path, default=Path("results"))
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("check", help="check your own tokens, one per line, and print one JSON event each")
    p.add_argument("file", nargs="?", help="file of tokens (default: stdin)")
    p.add_argument("--alg", default="RS256,ES256,PS256,EdDSA", help="algorithms your issuer uses")
    p.add_argument("--source", default="cli", help="label for where the tokens came from")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("rules", help="write the Sigma, KQL and LEQL rules")
    p.add_argument("--out", type=Path, default=Path("rules"))
    p.set_defaults(func=cmd_rules)

    args = parser.parse_args(argv)
    return args.func(args)
