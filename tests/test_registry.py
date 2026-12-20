import pytest

from qerckhoff.core.registry import RuleRegistry
from qerckhoff.core.rule import Rule
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import parse_shell


class DummyRule(Rule):
    rule_id = "QK999"
    title = "Dummy"
    severity = Severity.LOW

    def check(self, path, commands):
        for command in commands:
            if "bad" in command.words:
                yield self.finding("found bad", path, command.line, command.source)


class OtherRule(DummyRule):
    rule_id = "QK002"


def test_register_and_get():
    reg = RuleRegistry()
    reg.register(DummyRule)
    assert reg.get("QK999").title == "Dummy"


def test_get_ignores_case():
    reg = RuleRegistry()
    reg.register(DummyRule)
    assert reg.get("qk999").rule_id == "QK999"


def test_duplicate_id_is_rejected():
    reg = RuleRegistry()
    reg.register(DummyRule)
    with pytest.raises(ValueError, match="duplicate rule id"):
        reg.register(DummyRule)


def test_unknown_id_is_rejected():
    with pytest.raises(ValueError, match="unknown rule"):
        RuleRegistry().get("QK404")


def test_all_is_sorted_by_id():
    reg = RuleRegistry()
    reg.register(DummyRule)
    reg.register(OtherRule)
    assert [rule.rule_id for rule in reg.all()] == ["QK002", "QK999"]


def test_rule_cannot_be_used_without_check():
    with pytest.raises(TypeError):
        Rule()


def test_rule_check_yields_findings_with_rule_data():
    commands = parse_shell("echo fine\necho bad\n")
    findings = list(DummyRule().check("a.sh", commands))
    assert len(findings) == 1
    assert findings[0].rule_id == "QK999"
    assert findings[0].severity == Severity.LOW
    assert findings[0].location == "a.sh:2"