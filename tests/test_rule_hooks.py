"""The default check_source hook finds nothing."""

from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity


class Quiet(Rule):
    rule_id = "QK000"
    title = "Test rule"
    severity = Severity.INFO

    def check(self, path, commands):
        return ()


def test_check_source_defaults_to_no_findings():
    assert list(Quiet().check_source("a.sh", "echo hi\n")) == []
