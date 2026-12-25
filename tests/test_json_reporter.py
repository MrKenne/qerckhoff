"""Tests for the JSON reporter."""

import json

from qerckhoff import __version__
from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity
from qerckhoff.reporters.json_report import SCHEMA_VERSION, format_json


def make(
    rule_id="QK001",
    severity=Severity.HIGH,
    path="a.sh",
    line=1,
    message="msg",
    snippet="cmd",
):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        path=path,
        line=line,
        snippet=snippet,
    )


def load(findings, files_scanned=0):
    return json.loads(format_json(findings, files_scanned))


def test_empty_report_shape():
    data = load([])
    assert data["findings"] == []
    assert data["summary"]["findings"] == 0
    assert set(data["summary"]["by_severity"].values()) == {0}


def test_header_names_the_tool_and_the_schema():
    data = load([])
    assert data["schema_version"] == SCHEMA_VERSION == 1
    assert data["tool"] == {"name": "qerckhoff", "version": __version__}


def test_finding_fields():
    finding = make(
        rule_id="QK003",
        severity=Severity.CRITICAL,
        path="x/b.sh",
        line=7,
        message="hardcoded",
        snippet="openssl enc -K 00",
    )
    (item,) = load([finding])["findings"]
    assert item == {
        "rule_id": "QK003",
        "severity": "critical",
        "message": "hardcoded",
        "path": "x/b.sh",
        "line": 7,
        "snippet": "openssl enc -K 00",
    }


def test_findings_are_sorted_by_path_line_and_rule():
    findings = [
        make(path="b.sh", line=1),
        make(path="a.sh", line=5, rule_id="QK002"),
        make(path="a.sh", line=5, rule_id="QK001"),
        make(path="a.sh", line=2),
    ]
    order = [(i["path"], i["line"], i["rule_id"]) for i in load(findings)["findings"]]
    assert order == [
        ("a.sh", 2, "QK001"),
        ("a.sh", 5, "QK001"),
        ("a.sh", 5, "QK002"),
        ("b.sh", 1, "QK001"),
    ]


def test_severity_counts():
    findings = [
        make(severity=Severity.CRITICAL),
        make(severity=Severity.HIGH, line=2),
        make(severity=Severity.HIGH, line=3),
        make(severity=Severity.MEDIUM, line=4),
    ]
    summary = load(findings)["summary"]
    assert summary["findings"] == 4
    assert summary["by_severity"] == {
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 0,
        "info": 0,
    }


def test_severity_keys_are_listed_highest_first():
    keys = list(load([])["summary"]["by_severity"])
    assert keys == ["critical", "high", "medium", "low", "info"]


def test_files_scanned_is_passed_through():
    assert load([], files_scanned=12)["summary"]["files_scanned"] == 12


def test_odd_characters_survive_a_round_trip():
    message = 'quote " backslash \\ tab \t caf\u00e9 \u2713'
    text = format_json([make(message=message)])
    assert text.isascii()
    assert json.loads(text)["findings"][0]["message"] == message


def test_output_is_indented_and_has_no_trailing_newline():
    text = format_json([])
    assert "\n  " in text
    assert not text.endswith("\n")
