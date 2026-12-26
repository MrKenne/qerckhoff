"""Each implemented rule must flag its vulnerable sample and clear its twin."""

import re
from pathlib import Path

import pytest

from qerckhoff.scanner import scan_file

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
TARGET = re.compile(r"^# qerckhoff-target: (QK\d{3})$", re.MULTILINE)

# Add each rule's id here on the day it is implemented.
IMPLEMENTED = {
    "QK001",
    "QK002",
    "QK003",
    "QK004",
    "QK005",
    "QK006",
    "QK007",
    "QK008",
    "QK009",
}


def implemented_samples():
    samples = []
    for path in sorted((CORPUS / "vulnerable").glob("*.sh")):
        match = TARGET.search(path.read_text(encoding="utf-8"))
        if match and match.group(1) in IMPLEMENTED:
            samples.append((path.name, match.group(1)))
    return samples


SAMPLES = implemented_samples()


def rule_ids(path):
    return {finding.rule_id for finding in scan_file(path)}


def test_every_implemented_rule_has_a_sample():
    assert {target for _, target in SAMPLES} == IMPLEMENTED


@pytest.mark.parametrize(("name", "target"), SAMPLES)
def test_vulnerable_sample_triggers_its_rule(name, target):
    assert target in rule_ids(CORPUS / "vulnerable" / name)


@pytest.mark.parametrize(("name", "target"), SAMPLES)
def test_fixed_twin_does_not_trigger_its_rule(name, target):
    assert target not in rule_ids(CORPUS / "fixed" / name)