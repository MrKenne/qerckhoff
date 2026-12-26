"""Tests for `qerckhoff explain`."""

import pytest

from qerckhoff.cli import main
from qerckhoff.core.registry import registry
from qerckhoff.explain import run_explain
from qerckhoff.rule_docs import RULE_DOCS

HEADINGS = ("What it is", "Why it matters", "Vulnerable", "Safer", "Try it")


def test_known_rule_has_every_section():
    result = run_explain("QK001")
    assert result.exit_code == 0
    assert result.errors == ()
    assert result.report.startswith("QK001  ")
    for heading in HEADINGS:
        assert heading in result.report


def test_case_and_spaces_do_not_matter():
    assert run_explain(" qk003 ").report == run_explain("QK003").report


def test_unknown_rule_is_an_error():
    result = run_explain("QK999")
    assert result.exit_code == 2
    assert result.report == ""
    assert "unknown rule" in result.errors[0]
    assert "QK001" in result.errors[0]


@pytest.mark.parametrize("value", [None, "", "   "])
def test_no_id_lists_every_rule(value):
    result = run_explain(value)
    assert result.exit_code == 0
    for rule_id in RULE_DOCS:
        assert rule_id in result.report


def test_status_matches_the_registry():
    implemented = {r.rule_id: r.severity.name.lower() for r in registry.all()}
    for rule_id in RULE_DOCS:
        header = run_explain(rule_id).report.splitlines()[0]
        expected = implemented.get(rule_id, "planned")
        assert header.endswith(f"[{expected}]")


def test_severity_of_qk003_is_critical():
    assert run_explain("QK003").report.splitlines()[0].endswith("[critical]")


@pytest.mark.parametrize("rule_id", list(RULE_DOCS))
def test_examples_are_shown(rule_id):
    report = run_explain(rule_id).report
    doc = RULE_DOCS[rule_id]
    assert doc.bad.splitlines()[0] in report
    assert doc.fix.splitlines()[0] in report


@pytest.mark.parametrize("rule_id", list(RULE_DOCS))
def test_prose_lines_fit_the_terminal(rule_id):
    for line in run_explain(rule_id).report.splitlines():
        if line.startswith("  ") and not line.startswith("    "):
            assert len(line) <= 78


def test_lab_demo_is_mentioned_when_there_is_one():
    assert "bash lab/qk001_ecb_demo.sh" in run_explain("QK001").report
    assert "bash lab/" not in run_explain("QK003").report


def test_cli_explain_prints_the_rule(capsys):
    code = main(["explain", "QK003"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith("QK003  Hardcoded key or password")


def test_cli_explain_unknown_rule(capsys):
    code = main(["explain", "QK999"])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "unknown rule" in captured.err


def test_cli_explain_without_id_lists_rules(capsys):
    code = main(["explain"])
    out = capsys.readouterr().out
    assert code == 0
    assert "QK001" in out
    assert "QK009" in out
