"""Tests for the SARIF reporter."""

import json

import pytest

from qerckhoff import __version__
from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity
from qerckhoff.reporters.sarif import (
    LEVELS,
    SARIF_VERSION,
    SECURITY_SEVERITY,
    build_sarif,
    format_sarif,
)


def make(**changes) -> Finding:
    values = {
        "rule_id": "QK001",
        "severity": Severity.HIGH,
        "message": "Bad.",
        "path": "a.sh",
        "line": 1,
        "snippet": "cmd",
    }
    values.update(changes)
    return Finding(**values)


def run_of(findings, **kwargs):
    return build_sarif(findings, **kwargs)["runs"][0]


def artifact_of(result):
    return result["locations"][0]["physicalLocation"]["artifactLocation"]


def test_empty_report_is_valid_sarif_2_1_0():
    sarif = build_sarif([])
    assert sarif["version"] == SARIF_VERSION == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    [run] = sarif["runs"]
    assert run["results"] == []
    assert run["tool"]["driver"]["name"] == "qerckhoff"
    assert run["tool"]["driver"]["version"] == __version__


def test_driver_lists_every_registered_rule_sorted():
    rules = run_of([])["tool"]["driver"]["rules"]
    ids = [rule["id"] for rule in rules]
    assert ids == sorted(ids)
    assert {f"QK{n:03d}" for n in range(1, 10)} <= set(ids)


def test_each_rule_has_the_fields_github_reads():
    for rule in run_of([])["tool"]["driver"]["rules"]:
        assert rule["name"]
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert 0 <= float(rule["properties"]["security-severity"]) <= 10
        assert "security" in rule["properties"]["tags"]
        assert f"qerckhoff explain {rule['id']}" in rule["help"]["text"]


def test_rule_levels_follow_the_severity():
    rules = run_of([])["tool"]["driver"]["rules"]
    by_id = {rule["id"]: rule for rule in rules}
    assert by_id["QK003"]["defaultConfiguration"]["level"] == "error"
    assert by_id["QK003"]["properties"]["security-severity"] == "9.5"
    assert by_id["QK004"]["defaultConfiguration"]["level"] == "warning"
    assert by_id["QK004"]["properties"]["security-severity"] == "5.0"


def test_every_severity_has_a_level_and_a_score():
    assert set(LEVELS) == set(Severity)
    assert set(SECURITY_SEVERITY) == set(Severity)


def test_security_scores_rise_with_severity():
    scores = [float(SECURITY_SEVERITY[level]) for level in sorted(Severity)]
    assert scores == sorted(scores)
    assert len(set(scores)) == len(scores)


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "note"),
    ],
)
def test_severity_maps_to_a_sarif_level(severity, level):
    [result] = run_of([make(severity=severity)])["results"]
    assert result["level"] == level


def test_result_carries_rule_message_and_location():
    finding = make(
        path="corpus/x.sh", line=7, message="ECB is bad.", snippet="openssl enc"
    )
    [result] = run_of([finding])["results"]
    place = result["locations"][0]["physicalLocation"]
    assert result["ruleId"] == "QK001"
    assert result["message"] == {"text": "ECB is bad."}
    assert place["artifactLocation"] == {
        "uri": "corpus/x.sh",
        "uriBaseId": "%SRCROOT%",
    }
    assert place["region"] == {"startLine": 7, "snippet": {"text": "openssl enc"}}


def test_empty_snippet_is_left_out():
    [result] = run_of([make(line=3, snippet="")])["results"]
    place = result["locations"][0]["physicalLocation"]
    assert place["region"] == {"startLine": 3}


def test_rule_index_points_at_the_matching_rule():
    run = run_of([make(rule_id="QK006"), make(rule_id="QK001", line=2)])
    rules = run["tool"]["driver"]["rules"]
    assert len(run["results"]) == 2
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_unknown_rule_has_no_rule_index():
    [result] = run_of([make(rule_id="QK999")])["results"]
    assert result["ruleId"] == "QK999"
    assert "ruleIndex" not in result


def test_results_are_sorted_by_path_then_line():
    findings = [
        make(path="b.sh", line=1),
        make(path="a.sh", line=9),
        make(path="a.sh", line=2),
    ]
    results = run_of(findings)["results"]
    lines = [
        r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in results
    ]
    assert lines == [2, 9, 1]


def test_absolute_path_inside_the_root_becomes_relative(tmp_path):
    path = (tmp_path / "sub" / "x.sh").as_posix()
    [result] = run_of([make(path=path)], root=tmp_path)["results"]
    assert artifact_of(result) == {"uri": "sub/x.sh", "uriBaseId": "%SRCROOT%"}


def test_path_outside_the_root_becomes_a_file_uri(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    path = (tmp_path / "other.sh").as_posix()
    [result] = run_of([make(path=path)], root=root)["results"]
    artifact = artifact_of(result)
    assert artifact["uri"].startswith("file:///")
    assert artifact["uri"].endswith("/other.sh")
    assert "uriBaseId" not in artifact


def test_spaces_in_a_path_are_percent_encoded():
    [result] = run_of([make(path="my dir/x.sh")])["results"]
    assert artifact_of(result)["uri"] == "my%20dir/x.sh"


def test_format_sarif_is_ascii_json_without_a_trailing_newline():
    text = format_sarif([make(message="caf\u00e9")])
    assert text.isascii()
    assert "\\u00e9" in text
    assert not text.endswith("\n")


def test_format_sarif_round_trips():
    findings = [make(), make(rule_id="QK003", severity=Severity.CRITICAL, line=4)]
    assert json.loads(format_sarif(findings)) == build_sarif(findings)
