from pathlib import Path

import pytest

from qerckhoff.core.registry import registry
from qerckhoff.core.severity import Severity
from qerckhoff.frontends.shell import parse_shell
from qerckhoff.rules.qk003_hardcoded_key import HardcodedKey

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
OTHER_SAMPLES = sorted(
    path for path in CORPUS.glob("*/*.sh") if not path.name.startswith("qk003")
)
RULE = HardcodedKey()


def run(text):
    return list(RULE.check("t.sh", parse_shell(text)))


def test_vulnerable_sample_is_flagged():
    text = (CORPUS / "vulnerable" / "qk003_hardcoded_key.sh").read_text(
        encoding="utf-8"
    )
    expected_line = next(
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if line.startswith("openssl enc")
    )
    findings = run(text)
    assert len(findings) == 1
    assert findings[0].rule_id == "QK003"
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].line == expected_line


def test_fixed_twin_is_clean():
    text = (CORPUS / "fixed" / "qk003_hardcoded_key.sh").read_text(encoding="utf-8")
    assert run(text) == []


@pytest.mark.parametrize(
    "path", OTHER_SAMPLES, ids=lambda path: f"{path.parent.name}/{path.name}"
)
def test_other_samples_are_not_flagged(path):
    assert run(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "text",
    [
        'openssl enc -aes-128-cbc -K 0011223344556677 -iv "$IV" -in a\n',
        "openssl enc -aes-128-cbc -k hunter2 -in a -out b\n",
        "openssl enc -aes-128-cbc -pass pass:hunter2 -in a -out b\n",
        "openssl pkcs12 -export -passout pass:hunter2 -in c.pem -out c.p12\n",
        "openssl rsa -in k.pem -passin pass:hunter2 -out o.pem\n",
        "openssl dgst -sha256 -mac HMAC -macopt hexkey:00ff -out m f\n",
        "openssl dgst -sha256 -mac HMAC -macopt key:secret -out m f\n",
    ],
)
def test_hardcoded_secrets_are_flagged(text):
    assert len(run(text)) == 1


@pytest.mark.parametrize(
    "text",
    [
        'openssl enc -aes-128-cbc -K "$KEY" -iv 00 -in a\n',
        "openssl enc -aes-128-cbc -pass env:PW -in a\n",
        "openssl enc -aes-128-cbc -pass file:pw.txt -in a\n",
        'openssl enc -aes-128-cbc -pass "pass:$PW" -in a\n',
        'openssl dgst -sha256 -mac HMAC -macopt hexkey:"$MAC" f\n',
        "# openssl enc -aes-128-cbc -K 00ff -in a\n",
        "echo -k secret\n",
        "openssl enc -aes-128-cbc -pbkdf2 -in a -out b\n",
    ],
)
def test_near_misses_are_not_flagged(text):
    assert run(text) == []


def test_one_finding_per_command():
    text = "openssl enc -aes-128-cbc -K 00 -pass pass:x -in a\n"
    assert len(run(text)) == 1


def test_rule_is_registered():
    assert registry.get("qk003").title == "Hardcoded key or password"