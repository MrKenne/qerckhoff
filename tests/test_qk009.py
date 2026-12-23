"""Tests for QK009 (DES, 3DES, RC4, RC2)."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text


def qk009(text: str):
    return [f for f in scan_text("demo.sh", text) if f.rule_id == "QK009"]


FLAGGED = [
    "openssl enc -des3 -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -des-ede3-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -des-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -des-ecb -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -rc4 -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -rc4-40 -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -rc2-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl enc -cipher des-ede3-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl des-ede3-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl genrsa -des3 -out key.pem 2048\n",
    "openssl s_client -connect example.com:443 -cipher DES-CBC3-SHA\n",
    "cat a | openssl enc -des3 -pbkdf2 -pass env:PW > b\n",
    "openssl enc \\\n  -des3 \\\n  -pbkdf2 -in a\n",
    "openssl enc -d -des3 -pbkdf2 -in b -out a -pass env:PW\n",
]

CLEAN = [
    "openssl enc -aes-256-cbc -pbkdf2 -in a -out b -pass env:PW\n",
    "openssl genrsa -aes256 -out key.pem 2048\n",
    "openssl dgst -sha256 des.txt\n",
    "openssl enc -chacha20 -pbkdf2 -in a -pass env:PW\n",
    "openssl s_client -connect h:443 -cipher 'ALL:!RC4'\n",
    "# openssl enc -des3 -in a -out b\n",
    "mytool -des3 --input a\n",
    "openssl enc -aes-256-cbc -pbkdf2 -in des3.txt -out rc4.bin -pass env:PW\n",
    "openssl rand -hex 16\n",
]

LABELS = [
    ("openssl enc -des3 -pbkdf2 -in a\n", "3DES"),
    ("openssl enc -des-ede3-cbc -pbkdf2 -in a\n", "3DES"),
    ("openssl enc -des-cbc -pbkdf2 -in a\n", "DES"),
    ("openssl enc -rc4 -pbkdf2 -in a\n", "RC4"),
    ("openssl enc -rc2-cbc -pbkdf2 -in a\n", "RC2"),
    ("openssl s_client -cipher DES-CBC3-SHA -connect h:443\n", "3DES"),
]


@pytest.mark.parametrize("text", FLAGGED)
def test_legacy_cipher_is_flagged(text):
    assert len(qk009(text)) == 1


@pytest.mark.parametrize("text", CLEAN)
def test_modern_or_unrelated_commands_are_not_flagged(text):
    assert qk009(text) == []


def test_severity_is_high():
    assert qk009(FLAGGED[0])[0].severity is Severity.HIGH


def test_reports_the_line_of_the_command():
    text = "#!/bin/bash\n\nopenssl enc -des3 -pbkdf2 -in a\n"
    assert [f.line for f in qk009(text)] == [3]


def test_one_finding_per_command():
    assert len(qk009("openssl enc -des3 -rc4 -pbkdf2 -in a\n")) == 1


def test_two_commands_give_two_findings():
    text = "openssl enc -des3 -pbkdf2 -in a\nopenssl enc -rc4 -pbkdf2 -in b\n"
    assert [f.line for f in qk009(text)] == [1, 2]


@pytest.mark.parametrize(("text", "label"), LABELS)
def test_message_names_the_cipher(text, label):
    assert label in qk009(text)[0].message


def test_plain_des_is_not_called_3des():
    message = qk009("openssl enc -des-cbc -pbkdf2 -in a\n")[0].message
    assert "3DES" not in message


def test_message_suggests_aes():
    assert "AES" in qk009(FLAGGED[0])[0].message
