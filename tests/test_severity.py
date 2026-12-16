import pytest

from qerckhoff.core.severity import Severity


def test_severities_are_ordered():
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM
    assert Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


def test_label_is_lowercase_name():
    assert Severity.HIGH.label == "high"


def test_from_name_ignores_case_and_spaces():
    assert Severity.from_name(" High ") is Severity.HIGH


def test_from_name_rejects_unknown_names():
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.from_name("catastrophic")