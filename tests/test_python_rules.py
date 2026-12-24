"""Tests for the Python side of QK006 and QK009."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text

HASHES = "from cryptography.hazmat.primitives import hashes\n"
ALGORITHMS = "from cryptography.hazmat.primitives.ciphers import algorithms\n"


def found(rule_id: str, text: str):
    return [f for f in scan_text("demo.py", text) if f.rule_id == rule_id]


QK006_FLAGGED = [
    "import hashlib\nhashlib.md5(b'x')\n",
    "import hashlib\nhashlib.sha1(b'x').hexdigest()\n",
    "from hashlib import md5\nmd5(b'x')\n",
    "import hashlib as h\nh.sha1(b'x')\n",
    "import hashlib\nhashlib.new('md5', b'x')\n",
    "import hashlib\nhashlib.new('SHA1')\n",
    "import hashlib\nhashlib.pbkdf2_hmac('sha1', b'pw', b'salt', 1000)\n",
    "from Crypto.Hash import MD5\nMD5.new(b'x')\n",
    "from Cryptodome.Hash import SHA1\nSHA1.new()\n",
    HASHES + "hashes.Hash(hashes.SHA1())\n",
]

QK006_CLEAN = [
    "import hashlib\nhashlib.sha256(b'x')\n",
    "import hashlib\nhashlib.new('sha256')\n",
    "import hashlib\nhashlib.pbkdf2_hmac('sha256', b'pw', b'salt', 600000)\n",
    "import hashlib\nhashlib.new(name)\n",
    "from hashlib import sha256\nsha256(b'x')\n",
    "# hashlib.md5(b'x')\n",
    "md5(b'x')\n",
    "import mylib\nmylib.md5(b'x')\n",
    "x = 'hashlib.md5'\n",
    "def broken(:\n",
]

QK009_FLAGGED = [
    "from Crypto.Cipher import DES\nDES.new(k, DES.MODE_CBC, iv)\n",
    "from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC, iv)\n",
    "from Crypto.Cipher import ARC4\nARC4.new(k)\n",
    "from Crypto.Cipher import ARC2\nARC2.new(k, ARC2.MODE_CBC, iv)\n",
    "from Cryptodome.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC, iv)\n",
    "from Crypto.Cipher import DES as D\nD.new(k)\n",
    "import Crypto.Cipher.DES\nCrypto.Cipher.DES.new(k)\n",
    ALGORITHMS + "algorithms.TripleDES(key)\n",
    ALGORITHMS + "algorithms.ARC4(key)\n",
]

QK009_CLEAN = [
    "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)\n",
    ALGORITHMS + "algorithms.AES(key)\n",
    "from Crypto.Cipher import ChaCha20\nChaCha20.new(key=k)\n",
    "# DES.new(k)\n",
    "import mylib\nmylib.DES.new(k)\n",
]

QK009_LABELS = [
    ("from Crypto.Cipher import DES\nDES.new(k)\n", "DES"),
    ("from Crypto.Cipher import DES3\nDES3.new(k)\n", "3DES"),
    ("from Crypto.Cipher import ARC4\nARC4.new(k)\n", "RC4"),
    ("from Crypto.Cipher import ARC2\nARC2.new(k)\n", "RC2"),
]


@pytest.mark.parametrize("text", QK006_FLAGGED)
def test_qk006_flags_weak_hashes(text):
    assert len(found("QK006", text)) == 1


@pytest.mark.parametrize("text", QK006_CLEAN)
def test_qk006_ignores_strong_or_unrelated_code(text):
    assert found("QK006", text) == []


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("import hashlib\nhashlib.md5(b'x')\n", "MD5"),
        ("import hashlib\nhashlib.sha1(b'x')\n", "SHA-1"),
        ("import hashlib\nhashlib.new('md5')\n", "MD5"),
    ],
)
def test_qk006_message_names_the_algorithm(text, name):
    assert name in found("QK006", text)[0].message


def test_qk006_severity_and_line():
    text = "import hashlib\n\nhashlib.md5(b'x')\n"
    (finding,) = found("QK006", text)
    assert finding.severity is Severity.MEDIUM
    assert finding.line == 3


@pytest.mark.parametrize("text", QK009_FLAGGED)
def test_qk009_flags_legacy_ciphers(text):
    assert len(found("QK009", text)) == 1


@pytest.mark.parametrize("text", QK009_CLEAN)
def test_qk009_ignores_modern_or_unrelated_code(text):
    assert found("QK009", text) == []


@pytest.mark.parametrize(("text", "label"), QK009_LABELS)
def test_qk009_message_names_the_cipher(text, label):
    assert label in found("QK009", text)[0].message


def test_qk009_plain_des_is_not_called_3des():
    text = "from Crypto.Cipher import DES\nDES.new(k)\n"
    assert "3DES" not in found("QK009", text)[0].message


def test_qk009_severity_and_line():
    text = "from Crypto.Cipher import DES\n\nDES.new(k)\n"
    (finding,) = found("QK009", text)
    assert finding.severity is Severity.HIGH
    assert finding.line == 3


def test_both_rules_in_one_file_are_sorted_by_line():
    text = (
        "import hashlib\n"
        "from Crypto.Cipher import DES\n"
        "hashlib.md5(b'x')\n"
        "DES.new(k)\n"
    )
    result = [(f.line, f.rule_id) for f in scan_text("demo.py", text)]
    assert result == [(3, "QK006"), (4, "QK009")]
