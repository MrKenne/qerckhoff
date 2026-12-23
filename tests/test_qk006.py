"""Tests for QK006 (MD5 / SHA-1)."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text


def qk006(text: str):
    return [f for f in scan_text("demo.sh", text) if f.rule_id == "QK006"]


FLAGGED = [
    "openssl dgst -md5 file.txt\n",
    "openssl dgst -sha1 file.txt\n",
    "openssl md5 file.txt\n",
    "openssl sha1 file.txt\n",
    "openssl dgst -digest sha1 file.txt\n",
    "openssl enc -aes-256-cbc -pbkdf2 -md sha1 -in a -out b -pass env:PW\n",
    "openssl enc -aes-256-cbc -pbkdf2 -md MD5 -in a -out b -pass env:PW\n",
    "openssl req -new -sha1 -key k.pem -out r.csr\n",
    "openssl x509 -in c.pem -noout -fingerprint -sha1\n",
    "cat a | openssl dgst -md5\n",
    "md5sum file.txt\n",
    "sha1sum file.txt\n",
    "openssl dgst \\\n  -md5 \\\n  file.txt\n",
]

CLEAN = [
    "openssl dgst -sha256 file.txt\n",
    "openssl sha256 file.txt\n",
    "openssl dgst -sha3-256 file.txt\n",
    "openssl enc -aes-256-cbc -pbkdf2 -md sha256 -in a -pass env:PW\n",
    'openssl enc -aes-256-cbc -pbkdf2 -md "$HASH" -in a -pass env:PW\n',
    "# openssl dgst -md5 file.txt\n",
    "mytool -md5 file.txt\n",
    "sha256sum file.txt\n",
    "openssl dgst -sha256 md5.txt\n",
    "openssl x509 -in sha1.pem -noout -subject\n",
    "openssl rand -hex 16\n",
]


@pytest.mark.parametrize("text", FLAGGED)
def test_weak_hash_is_flagged(text):
    assert len(qk006(text)) == 1


@pytest.mark.parametrize("text", CLEAN)
def test_strong_or_unrelated_commands_are_not_flagged(text):
    assert qk006(text) == []


def test_severity_is_medium():
    assert qk006(FLAGGED[0])[0].severity is Severity.MEDIUM


def test_reports_the_line_of_the_command():
    text = "#!/bin/bash\n\nopenssl dgst -md5 file.txt\n"
    assert [f.line for f in qk006(text)] == [3]


def test_one_finding_per_command():
    assert len(qk006("openssl dgst -md5 -sha1 file.txt\n")) == 1


def test_two_commands_give_two_findings():
    text = "openssl dgst -md5 a\nopenssl dgst -sha1 b\n"
    assert [f.line for f in qk006(text)] == [1, 2]


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("openssl dgst -md5 a\n", "MD5"),
        ("openssl dgst -sha1 a\n", "SHA-1"),
        ("sha1sum a\n", "SHA-1"),
    ],
)
def test_message_names_the_algorithm(text, name):
    assert name in qk006(text)[0].message


def test_message_suggests_sha256():
    assert "SHA-256" in qk006(FLAGGED[0])[0].message
