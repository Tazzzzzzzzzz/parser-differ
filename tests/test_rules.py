import re
from pathlib import Path

import pytest

from parserdiffer import cli, rules
from parserdiffer.corpus import corpus
from parserdiffer.guard import CODES, inspect
from parserdiffer.tokens import b64, token

yaml = pytest.importorskip("yaml")
BUILT = rules.build()
FOLDER = Path(__file__).parent.parent / "rules"


def test_committed_rules_are_up_to_date():
    found = {p.relative_to(FOLDER).as_posix() for p in FOLDER.glob("*/*")}
    assert found == set(BUILT)
    assert all((FOLDER / name).read_text(encoding="utf-8") == text for name, text in BUILT.items())


def test_every_guard_finding_has_a_rule():
    assert {family for family, _ in CODES.values()} == set(rules.FAMILY_RULES)


def test_rules_fire_on_the_right_tokens():
    """Evaluate the simple Sigma rules against real guard output."""
    selections = {
        name: yaml.safe_load(BUILT[f"sigma/{name}.yml"])["detection"]["selection"]
        for name, *_ in rules.FAMILY_RULES.values()
    }

    def fired(tok):
        event = inspect(tok)
        return {n for n, s in selections.items()
                if event["event"] == s["event"] and s["families|contains"] in event["families"]}

    cases = {c.id: c.token for c in corpus()}
    assert fired(cases["valid"]) == set()
    assert fired(cases["dup-sub"]) == fired(cases["case-role"]) == {"jwt_ambiguous_claims"}
    assert fired(cases["alias-sig-padding"]) == {"jwt_respelled_token"}
    assert fired(cases["crit-unknown"]) == {"jwt_header_tampering"}


def test_alg_none_pattern():
    pattern = yaml.safe_load(BUILT["sigma/jwt_alg_none_in_url.yml"])["detection"]["selection"]["cs-uri-query|re"]
    assert pattern in BUILT["kql/jwt_alg_none_in_url.kql"] and pattern in BUILT["leql/jwt_alg_none_in_url.leql"]
    for header in ['{"alg":"none"}', '{"alg":"nOnE","typ":"JWT"}', '{"typ":"JWT","alg":"None"}', '{"alg": "none"}',
                   '{"typ": "JWT", "alg": "NONE"}']:
        assert re.search(pattern, f"t={b64(header.encode())}.e30."), header
    for case in corpus():
        if case.id not in ("alg-none", "alg-none-case", "dup-header-alg"):
            assert not re.search(pattern, case.token), case.id


def test_sigma_rules_parse():
    collection = pytest.importorskip("sigma.collection")
    for name, text in BUILT.items():
        if name.endswith(".yml"):
            parsed = collection.SigmaCollection.from_yaml(text)
            assert not [e for r in parsed.rules for e in r.errors], name


def test_check_command_reads_lines(tmp_path, capsys):
    good = token(b'{"sub":"alice"}')
    path = tmp_path / "tokens.txt"
    path.write_bytes(f"{good}\r\n\n{good}=\n".encode())
    assert cli.main(["check", "--alg", "HS256", str(path)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert ['"pass"' in line for line in lines] == [True, False]
