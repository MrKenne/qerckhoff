"""Every corpus sample must trigger only the rule it was written for."""

from pathlib import Path

import pytest

from qerckhoff.scanner import scan_file

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
VULNERABLE = sorted((CORPUS / "vulnerable").glob("*.sh"))
FIXED = sorted((CORPUS / "fixed").glob("*.sh"))


def target_of(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# qerckhoff-target:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"{path.name} has no qerckhoff-target header")


def test_corpus_has_nine_pairs():
    assert len(VULNERABLE) == 9
    assert len(FIXED) == 9


@pytest.mark.parametrize("path", VULNERABLE, ids=lambda p: p.name)
def test_vulnerable_sample_triggers_only_its_target(path):
    found = {f.rule_id for f in scan_file(path)}
    assert found <= {target_of(path)}


@pytest.mark.parametrize("path", FIXED, ids=lambda p: p.name)
def test_fixed_sample_is_clean(path):
    assert list(scan_file(path)) == []
