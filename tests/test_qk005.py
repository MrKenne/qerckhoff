"""Tests for QK005 (`openssl enc` without -pbkdf2)."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text


def qk005(text: str):
    return [f for f in scan_text("demo.sh", text) if f.rule_id == "QK005"]


FLAGGED = [
    "openssl enc -aes-256-cbc -salt -in a -out b -pass env:PW\n",
    "openssl enc -d -aes-256-cbc -in b -out a -pass env:PW\n",
    "openssl enc -cipher aes-256-cbc -in a -out b -pass env:PW\n",
    "openssl aes-256-cbc -in a -out b -pass env:PW\n",
    "openssl enc -des3 -in a -out b -k secret\n",
    "openssl enc -aes-256-cbc -e -in a -out b\n",
    "cat a | openssl enc -aes-256-cbc -pass env:PW > b\n",
    "openssl enc -aes-256-cbc \\\n  -salt \\\n  -pass env:PW\n",
]

CLEAN = [
    "openssl enc -aes-256-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in a -pass env:PW\n",
    "openssl enc -aes-256-cbc -iter 100000 -in a -out b -pass env:PW\n",
    'openssl enc -aes-256-cbc -K "$KEY" -iv "$IV" -in a -out b\n',
    "openssl enc -base64 -in a -out b\n",
    "openssl enc -d -base64 -in b -out a\n",
    "openssl dgst -sha256 a\n",
    "openssl rand -hex 16\n",
    "openssl genrsa -aes256 -out key.pem 2048\n",
    "# openssl enc -aes-256-cbc -in a -out b -pass env:PW\n",
]


@pytest.mark.parametrize("text", FLAGGED)
def test_missing_pbkdf2_is_flagged(text):
    assert len(qk005(text)) == 1


@pytest.mark.parametrize("text", CLEAN)
def test_safe_or_unrelated_commands_are_not_flagged(text):
    assert qk005(text) == []


def test_severity_is_medium():
    assert qk005(FLAGGED[0])[0].severity is Severity.MEDIUM


def test_reports_the_line_of_the_command():
    text = "#!/bin/bash\n\nopenssl enc -aes-256-cbc -in a -pass env:PW\n"
    assert [f.line for f in qk005(text)] == [3]


def test_one_finding_per_command():
    text = "openssl enc -aes-256-cbc -salt -salt -in a -pass env:PW\n"
    assert len(qk005(text)) == 1


def test_two_commands_give_two_findings():
    text = (
        "openssl enc -aes-256-cbc -in a -pass env:PW\n"
        "openssl enc -aes-256-cbc -in b -pass env:PW\n"
    )
    assert [f.line for f in qk005(text)] == [1, 2]


def test_message_names_the_fix():
    assert "-pbkdf2" in qk005(FLAGGED[0])[0].message
