from pathlib import Path

import pytest

from qerckhoff.core.registry import registry
from qerckhoff.frontends.shell import parse_shell
from qerckhoff.rules.qk002_static_iv import StaticIv

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
OTHER_SAMPLES = sorted(
    path for path in CORPUS.glob("*/*.sh") if not path.name.startswith("qk002")
)
RULE = StaticIv()


def run(text):
    return list(RULE.check("t.sh", parse_shell(text)))


def test_vulnerable_sample_is_flagged():
    text = (CORPUS / "vulnerable" / "qk002_static_iv.sh").read_text(encoding="utf-8")
    expected_line = next(
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if line.startswith("openssl enc")
    )
    findings = run(text)
    assert len(findings) == 1
    assert findings[0].rule_id == "QK002"
    assert findings[0].line == expected_line


def test_fixed_twin_is_clean():
    text = (CORPUS / "fixed" / "qk002_static_iv.sh").read_text(encoding="utf-8")
    assert run(text) == []


@pytest.mark.parametrize(
    "path", OTHER_SAMPLES, ids=lambda path: f"{path.parent.name}/{path.name}"
)
def test_other_samples_are_not_flagged(path):
    assert run(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "text",
    [
        "openssl enc -aes-128-cbc -K 00 -iv 00112233445566778899aabb -in a\n",
        "openssl enc -d -aes-128-cbc -K 00 -iv 0000 -in a -out b\n",
        "openssl aes-128-cbc -K 00 -iv 0000 -in a -out b\n",
    ],
)
def test_literal_ivs_are_flagged(text):
    assert len(run(text)) == 1


@pytest.mark.parametrize(
    "text",
    [
        'openssl enc -aes-128-cbc -K "$KEY" -iv "$IV" -in a\n',
        'openssl enc -aes-128-cbc -K "$KEY" -iv $(openssl rand -hex 16) -in a\n',
        "# openssl enc -aes-128-cbc -iv 0000 -in a\n",
        "echo -iv 0000\n",
        "openssl enc -aes-128-cbc -pbkdf2 -in a -out b\n",
        "openssl enc -aes-128-cbc -iv\n",
    ],
)
def test_near_misses_are_not_flagged(text):
    assert run(text) == []


def test_rule_is_registered():
    assert registry.get("qk002").title == "Static initialisation vector"