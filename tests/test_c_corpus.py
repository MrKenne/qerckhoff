"""Each C corpus sample triggers only the rule it was written for."""

from pathlib import Path

import pytest

from qerckhoff.scanner import scan_file

CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "c"
VULNERABLE = sorted((CORPUS / "vulnerable").glob("*.c"))
FIXED = sorted((CORPUS / "fixed").glob("*.c"))


def target_of(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("// qerckhoff-target:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"{path.name} has no qerckhoff-target header")


def test_c_corpus_has_five_pairs():
    assert [p.name for p in VULNERABLE] == [p.name for p in FIXED]
    assert len(VULNERABLE) == 5


@pytest.mark.parametrize("path", VULNERABLE, ids=lambda p: p.name)
def test_vulnerable_c_sample_triggers_its_rule(path):
    found = {f.rule_id for f in scan_file(path)}
    assert found == {target_of(path)}


@pytest.mark.parametrize("path", FIXED, ids=lambda p: p.name)
def test_fixed_c_sample_is_clean(path):
    assert scan_file(path) == []


@pytest.mark.parametrize("path", VULNERABLE + FIXED, ids=lambda p: p.name)
def test_c_sample_is_labelled_educational(path):
    first = path.read_text(encoding="utf-8").splitlines()[0]
    assert first.startswith("// EDUCATIONAL SAMPLE")
