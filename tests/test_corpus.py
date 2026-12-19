"""Checks on the structure of the shell corpus (not on any rule yet)."""

import re
from pathlib import Path

import pytest

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
VULNERABLE = CORPUS / "vulnerable"
FIXED = CORPUS / "fixed"
TARGET = re.compile(r"^# qerckhoff-target: (QK\d{3})$", re.MULTILINE)


def sample_names(folder):
    return sorted(path.name for path in folder.glob("*.sh"))


def target_of(path):
    match = TARGET.search(path.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def sample_id(path):
    return f"{path.parent.name}/{path.name}"


VULNERABLE_NAMES = sample_names(VULNERABLE)
ALL_SAMPLES = sorted(VULNERABLE.glob("*.sh")) + sorted(FIXED.glob("*.sh"))


def test_corpus_folders_exist():
    assert VULNERABLE.is_dir()
    assert FIXED.is_dir()


def test_every_vulnerable_sample_has_a_fixed_twin():
    assert sample_names(VULNERABLE) == sample_names(FIXED)


def test_corpus_covers_qk001_to_qk009():
    targets = {target_of(VULNERABLE / name) for name in VULNERABLE_NAMES}
    assert targets == {f"QK00{number}" for number in range(1, 10)}


def test_corpus_readme_mentions_every_sample():
    readme = (CORPUS / "README.md").read_text(encoding="utf-8")
    for name in VULNERABLE_NAMES:
        assert name in readme


@pytest.mark.parametrize("name", VULNERABLE_NAMES)
def test_twins_share_a_target_rule(name):
    vulnerable_target = target_of(VULNERABLE / name)
    assert vulnerable_target is not None
    assert target_of(FIXED / name) == vulnerable_target


@pytest.mark.parametrize("name", VULNERABLE_NAMES)
def test_file_name_starts_with_its_rule_id(name):
    target = target_of(VULNERABLE / name)
    assert target is not None
    assert name.startswith(target.lower() + "_")


@pytest.mark.parametrize("path", ALL_SAMPLES, ids=sample_id)
def test_sample_has_educational_header(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    assert "EDUCATIONAL SAMPLE" in "\n".join(lines[:5])