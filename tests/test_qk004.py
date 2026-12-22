"""Tests for QK004 (-nosalt)."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text


def qk004(text: str):
    return [f for f in scan_text("demo.sh", text) if f.rule_id == "QK004"]


FLAGGED = [
    "openssl enc -aes-256-cbc -pbkdf2 -nosalt -in a -out b -pass env:PW\n",
    "openssl enc -aes-256-cbc -nosalt -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -d -aes-256-cbc -pbkdf2 -nosalt -in b -out a -pass env:PW\n",
    "openssl aes-256-cbc -pbkdf2 -nosalt -in a -out b -pass env:PW\n",
    "cat a | openssl enc -aes-256-cbc -pbkdf2 -nosalt -pass env:PW > b\n",
    "openssl enc -aes-256-cbc \\\n  -pbkdf2 \\\n  -nosalt -pass env:PW\n",
]

CLEAN = [
    "openssl enc -aes-256-cbc -pbkdf2 -salt -in a -out b -pass env:PW\n",
    "openssl enc -aes-256-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "# openssl enc -aes-256-cbc -pbkdf2 -nosalt -in a -out b\n",
    "mytool -nosalt --input a\n",
    "openssl dgst -sha256 a\n",
]


@pytest.mark.parametrize("text", FLAGGED)
def test_nosalt_is_flagged(text):
    assert len(qk004(text)) == 1


@pytest.mark.parametrize("text", CLEAN)
def test_other_commands_are_not_flagged(text):
    assert qk004(text) == []


def test_severity_is_medium():
    findings = qk004(FLAGGED[0])
    assert findings[0].severity is Severity.MEDIUM


def test_reports_the_line_of_the_command():
    text = "#!/bin/bash\n\nopenssl enc -aes-256-cbc -pbkdf2 -nosalt -pass env:PW\n"
    assert [f.line for f in qk004(text)] == [3]


def test_one_finding_per_command():
    text = "openssl enc -aes-256-cbc -pbkdf2 -nosalt -nosalt -pass env:PW\n"
    assert len(qk004(text)) == 1


def test_two_commands_give_two_findings():
    text = (
        "openssl enc -aes-256-cbc -pbkdf2 -nosalt -pass env:PW -in a\n"
        "openssl enc -aes-256-cbc -pbkdf2 -nosalt -pass env:PW -in b\n"
    )
    assert [f.line for f in qk004(text)] == [1, 2]


def test_message_mentions_the_salt():
    assert "salt" in qk004(FLAGGED[0])[0].message.lower()
