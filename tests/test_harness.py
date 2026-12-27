import os

import pytest

from parserdiffer import harness, report
from parserdiffer.corpus import Case, corpus
from parserdiffer.fuzz import fuzz
from parserdiffer.harness import Parser, Reading, compare

ALICE, ADMIN = {"sub": "alice"}, {"sub": "admin"}


def case(expect="ambiguous", **kw):
    return Case("c", "title", "group", "a.b.c", expect, **kw)


def parser(name, claims=None, mode="verify", **kw):
    options = {"checks_time": True, "typed": False} | kw
    return Parser(name, mode, "x", "1", readings={"c": Reading(claims is not None, claims)}, **options)


def kinds(case, *parsers):
    return [f.kind for f in compare(case, list(parsers))]


def test_agreement_is_silent():
    assert kinds(case(), parser("a", ALICE), parser("b", ALICE)) == []
    assert kinds(case("reject"), parser("a"), parser("b")) == []


def test_kinds():
    assert kinds(case(), parser("a", ALICE), parser("b", ADMIN)) == ["identity"]
    assert kinds(case(), parser("a", ALICE), parser("b")) == ["split"]
    assert kinds(case("reject"), parser("a", ALICE), parser("b", ALICE)) == ["wrong-accept"]
    assert kinds(case("accept"), parser("a"), parser("b")) == ["interop"]
    assert kinds(case(), parser("a", ALICE), parser("d", ADMIN, mode="decode")) == ["view"]
    assert kinds(case(), parser("a", ALICE | {"n": 1}), parser("b", ALICE | {"n": 2})) == ["value"]


def test_harmless_differences_are_ignored():
    assert kinds(case(), parser("a", ALICE | {"aud": "x"}), parser("b", ALICE | {"aud": ["x"]})) == ["value"]
    assert kinds(case(), parser("a", ALICE | {"n": 1}), parser("b", ALICE, typed=True)) == []
    assert harness._plain({"n": 1.0, "x": [float("inf")]}) == {"n": 1, "x": [None]}


def test_libraries_that_skip_time_checks_are_left_out_of_time_cases():
    lax = parser("lax", ALICE, checks_time=False)
    assert kinds(case("reject", time=True), parser("a"), lax) == []
    assert kinds(case("reject"), parser("a"), lax) == ["wrong-accept"]


def test_fuzz_is_repeatable():
    assert fuzz(50, 3) == fuzz(50, 3) != fuzz(50, 4)


@pytest.fixture(scope="module")
def live():
    status = harness.available()
    langs = [lang for lang, problem in status.items() if not problem]
    if os.environ.get("ALL_RUNNERS"):
        assert len(langs) == len(status), status
    if not langs:
        pytest.skip("run parser-differ setup first")
    cases = corpus() + fuzz(500, 1)
    parsers = harness.run(cases, langs)
    return cases, parsers, harness.analyse(cases, parsers)


def test_controls_behave_in_every_library(live):
    cases, parsers, _ = live
    for c in cases:
        if c.group == "control":
            for p in parsers:
                if p.mode == "verify" and (p.checks_time or not c.time):
                    assert p.readings[c.id].ok == (c.expect == "accept"), (c.id, p.name, p.readings[c.id].error)


def test_unsigned_tokens_are_refused_by_every_library(live):
    _, parsers, _ = live
    for p in parsers:
        if p.mode == "verify":
            assert not any(p.readings[c].ok for c in ("alg-none", "alg-none-case", "embedded-jwk")), p.name


def test_guard_stops_every_critical_and_high_finding(live):
    _, _, findings = live
    assert findings
    assert [f.case.title for f in report.guard_gaps(findings) if f.severity in ("critical", "high")] == []


def test_report_renders(live):
    cases, parsers, findings = live
    text = report.markdown(cases, parsers, findings, {})
    assert "## Who accepts what" in text and "\0" not in text and "\ud800" not in text
