from pathlib import Path

import pytest

from qerckhoff.core.registry import registry
from qerckhoff.frontends.shell import parse_shell
from qerckhoff.rules.qk001_ecb import EcbMode

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
OTHER_SAMPLES = sorted(
    path for path in CORPUS.glob("*/*.sh") if not path.name.startswith("qk001")
)
RULE = EcbMode()


def run(text):
    return list(RULE.check("t.sh", parse_shell(text)))


def test_vulnerable_sample_is_flagged():
    text = (CORPUS / "vulnerable" / "qk001_ecb.sh").read_text(encoding="utf-8")
    expected_line = next(
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if line.startswith("openssl enc")
    )
    findings = run(text)
    assert len(findings) == 1
    assert findings[0].rule_id == "QK001"
    assert findings[0].line == expected_line


def test_fixed_twin_is_clean():
    text = (CORPUS / "fixed" / "qk001_ecb.sh").read_text(encoding="utf-8")
    assert run(text) == []


@pytest.mark.parametrize(
    "path", OTHER_SAMPLES, ids=lambda path: f"{path.parent.name}/{path.name}"
)
def test_other_samples_are_not_flagged(path):
    assert run(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "text",
    [
        "openssl enc -aes-128-ecb -in a -out b\n",
        "openssl enc -cipher aes-128-ecb -in a -out b\n",
        "openssl aes-128-ecb -in a -out b\n",
        "openssl enc -des-ecb -in a -out b\n",
    ],
)
def test_ecb_spellings_are_flagged(text):
    assert len(run(text)) == 1


@pytest.mark.parametrize(
    "text",
    [
        "# openssl enc -aes-128-ecb -in a -out b\n",
        "openssl enc -aes-128-cbc -in picture-ecb -out b\n",
        "echo -aes-128-ecb\n",
    ],
)
def test_near_misses_are_not_flagged(text):
    assert run(text) == []


def test_rule_is_registered():
    assert registry.get("qk001").title == "ECB mode"