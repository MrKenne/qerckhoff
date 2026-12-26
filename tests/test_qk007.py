"""Tests for QK007: encryption without authentication."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text

MODES = "from cryptography.hazmat.primitives.ciphers import modes\n"
DIRECT = "from cryptography.hazmat.primitives.ciphers.modes import CTR\n"
AEAD = "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
CTR = "openssl enc -aes-256-ctr -pbkdf2 -in a.txt -out a.enc\n"


def found(text: str, path: str = "demo.sh"):
    return [f for f in scan_text(path, text) if f.rule_id == "QK007"]


SHELL_FLAGGED = [
    "openssl enc -aes-256-ctr -pbkdf2 -in a.txt -out a.enc\n",
    "openssl enc -aes-128-cfb -pbkdf2 -in a.txt -out a.enc\n",
    "openssl enc -aes-256-ofb -pbkdf2 -in a.txt -out a.enc\n",
    "openssl enc -aes-128-cfb8 -pbkdf2 -in a.txt -out a.enc\n",
    "openssl enc -d -aes-256-ctr -pbkdf2 -in a.enc -out a.txt\n",
    "openssl enc -camellia-256-ofb -pbkdf2 -in a.txt -out a.enc\n",
    "openssl aes-256-ctr -pbkdf2 -in a.txt -out a.enc\n",
]

SHELL_QUIET = [
    "openssl enc -aes-256-cbc -pbkdf2 -in a.txt -out a.enc\n",
    "openssl enc -aes-256-ecb -pbkdf2 -in a.txt -out a.enc\n",
    "openssl enc -aes-256-cbc -pbkdf2 -in a-ctr.txt -out a-ofb.enc\n",
    "echo openssl enc -aes-256-ctr\n",
    "openssl dgst -sha256 a.txt\n",
]

PYTHON_FLAGGED = [
    (MODES + "modes.CBC(iv)\n", "CBC"),
    (MODES + "modes.CTR(nonce)\n", "CTR"),
    (MODES + "modes.CFB(iv)\n", "CFB"),
    (MODES + "modes.OFB(iv)\n", "OFB"),
    (DIRECT + "CTR(nonce)\n", "CTR"),
]

PYTHON_QUIET = [
    MODES + "modes.GCM(nonce)\n",
    AEAD + "AESGCM(key).encrypt(nonce, data, None)\n",
    "import mylib\nmylib.modes.CBC(iv)\n",
    "def broken(:\n",
]


@pytest.mark.parametrize("text", SHELL_FLAGGED)
def test_flags_ctr_cfb_ofb_in_shell(text):
    assert len(found(text)) == 1


@pytest.mark.parametrize("text", SHELL_QUIET)
def test_shell_ignores_cbc_and_unrelated_commands(text):
    assert found(text) == []


@pytest.mark.parametrize(
    "mac",
    [
        "openssl dgst -sha256 -hmac secret a.enc\n",
        "openssl dgst -sha256 -mac HMAC -macopt hexkey:00 a.enc\n",
        "openssl mac -digest sha256 -macopt hexkey:00 -in a.enc HMAC\n",
    ],
)
def test_a_mac_in_the_same_file_clears_it(mac):
    assert found(CTR + mac) == []
    assert found(mac + CTR) == []


def test_a_plain_digest_is_not_a_mac():
    assert len(found(CTR + "openssl dgst -sha256 a.enc\n")) == 1


def test_severity_line_and_snippet():
    text = "echo start\nopenssl enc -aes-256-ctr -pbkdf2 -in a -out b\n"
    [finding] = found(text)
    assert finding.severity is Severity.MEDIUM
    assert finding.line == 2
    assert "-aes-256-ctr" in finding.snippet


def test_message_names_the_mode():
    [finding] = found("openssl enc -aes-128-cfb8 -pbkdf2 -in a -out b\n")
    assert "CFB8" in finding.message


@pytest.mark.parametrize(("text", "mode"), PYTHON_FLAGGED)
def test_flags_cryptography_modes_in_python(text, mode):
    findings = found(text, "demo.py")
    assert len(findings) == 1
    assert mode in findings[0].message


@pytest.mark.parametrize("text", PYTHON_QUIET)
def test_python_ignores_authenticated_or_unrelated_code(text):
    assert found(text, "demo.py") == []


def test_aead_or_hmac_in_the_same_python_file_clears_it():
    cbc = MODES + "modes.CBC(iv)\n"
    assert len(found(cbc, "demo.py")) == 1
    assert found(cbc + AEAD + "AESGCM(key)\n", "demo.py") == []
    assert found(cbc + "import hmac\nhmac.new(k, d, 'sha256')\n", "demo.py") == []


def test_python_line_number():
    text = MODES + "\nx = modes.CTR(nonce)\n"
    assert [f.line for f in found(text, "demo.py")] == [3]
