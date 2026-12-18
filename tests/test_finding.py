import dataclasses

import pytest

from qerckhoff.core.finding import Finding
from qerckhoff.core.severity import Severity


def make_finding(**overrides):
    values = {
        "rule_id": "QK001",
        "severity": Severity.HIGH,
        "message": "ECB mode leaks patterns in the plaintext",
        "path": "demo/encrypt.sh",
        "line": 3,
        "snippet": "openssl enc -aes-128-ecb -in a -out b",
    }
    values.update(overrides)
    return Finding(**values)


def test_location_is_path_and_line():
    assert make_finding().location == "demo/encrypt.sh:3"


def test_to_dict_uses_severity_label():
    data = make_finding().to_dict()
    assert data["severity"] == "high"
    assert data["rule_id"] == "QK001"
    assert data["line"] == 3


def test_line_must_be_positive():
    with pytest.raises(ValueError, match="line must be 1 or more"):
        make_finding(line=0)


def test_finding_is_read_only():
    finding = make_finding()
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.line = 99