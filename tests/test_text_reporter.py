from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity
from qerckhoff.reporters.text import format_finding, format_text


def make(path="a.sh", line=1, rule_id="QK001", message="msg"):
    return Finding(rule_id, Severity.HIGH, message, path, line)


def test_format_finding_line():
    finding = make(line=3, message="uses ECB")
    assert format_finding(finding) == "a.sh:3: QK001 [high] uses ECB"


def test_empty_report():
    assert format_text([]) == "No findings."


def test_single_finding_summary():
    assert format_text([make()]).endswith("\n\n1 finding")


def test_findings_are_sorted_and_counted():
    report = format_text([make("b.sh", 1), make("a.sh", 9), make("a.sh", 2)])
    assert report == (
        "a.sh:2: QK001 [high] msg\n"
        "a.sh:9: QK001 [high] msg\n"
        "b.sh:1: QK001 [high] msg\n"
        "\n"
        "3 findings"
    )