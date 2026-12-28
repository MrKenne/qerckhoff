"""Recognising algorithms in shell, Python and C code."""

import pytest

from qerckhoff.catalog import CATALOG
from qerckhoff.inventory import Use, build_inventory, inventory_text


def labels(path, text):
    return [use.algorithm for use in inventory_text(path, text)]


def c_code(statement):
    return "void f(void) {\n    " + statement + "\n}\n"


SHELL = [
    ("openssl genrsa -out k.pem 2048", ["RSA"]),
    ("openssl req -x509 -newkey rsa:2048 -nodes -keyout k -out c", ["RSA"]),
    ("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256", ["EC"]),
    ("openssl genpkey -algorithm ED25519 -out k.pem", ["Ed25519"]),
    ("openssl dhparam -out dh.pem 2048", ["DH"]),
    ("openssl dsaparam -out d.pem 2048", ["DSA"]),
    ("ssh-keygen -t ed25519 -f key", ["Ed25519"]),
    ("ssh-keygen -t rsa -b 4096", ["RSA"]),
    ("ssh-keygen -t ecdsa-sk", ["EC"]),
    ("openssl enc -aes-256-cbc -pbkdf2 -in a -out b", ["AES-256"]),
    ("openssl enc -aes-128-ecb -pbkdf2 -in a -out b", ["AES-128"]),
    ("openssl enc -des3 -pbkdf2 -in a -out b", ["3DES"]),
    ("openssl enc -rc4 -pbkdf2 -in a -out b", ["RC4"]),
    ("openssl dgst -sha256 file", ["SHA-256"]),
    ("openssl dgst -md5 file", ["MD5"]),
    ("openssl md5 file", ["MD5"]),
    ("openssl aes-256-cbc -e -in a -out b", ["AES-256"]),
    ("md5sum file", ["MD5"]),
    ("sha256sum file", ["SHA-256"]),
    ("openssl enc -aes-256-cbc -md sha1 -in a", ["AES-256", "SHA-1"]),
    ("openssl req -newkey rsa:2048 -sha256 -nodes", ["RSA", "SHA-256"]),
    ("echo hello", []),
    ("openssl rand -hex 16", []),
    ("# openssl genrsa 2048", []),
]

PYTHON = [
    (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        ["RSA"],
    ),
    (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = ec.generate_private_key(ec.SECP256R1())\n",
        ["EC"],
    ),
    (
        "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
        "key = ed25519.Ed25519PrivateKey.generate()\n",
        ["Ed25519"],
    ),
    ("from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n", ["RSA"]),
    ("import hashlib\nh = hashlib.sha256(b'x')\n", ["SHA-256"]),
    ("import hashlib\nh = hashlib.md5(b'x')\n", ["MD5"]),
    ("import hashlib\nh = hashlib.sha3_256(b'x')\n", ["SHA-3"]),
    ("import hashlib\nh = hashlib.new('sha1')\n", ["SHA-1"]),
    (
        "import hashlib\nk = hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)\n",
        ["SHA-256"],
    ),
    (
        "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_GCM)\n",
        ["AES"],
    ),
    (
        "from cryptography.hazmat.primitives.ciphers import algorithms\n"
        "c = algorithms.AES(key)\n",
        ["AES"],
    ),
    (
        "from cryptography.hazmat.primitives.ciphers import algorithms\n"
        "c = algorithms.TripleDES(key)\n",
        ["3DES"],
    ),
    (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "box = AESGCM(key)\n",
        ["AES"],
    ),
    ("print('hello')\n", []),
    ("def broken(:\n", []),
]

C = [
    ("RSA *r = RSA_new();", ["RSA"]),
    ("EC_KEY *k = EC_KEY_new_by_curve_name(1);", ["EC"]),
    ("ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);", ["Ed25519"]),
    ('ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);', ["RSA"]),
    ("EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);", ["AES-256"]),
    ("const EVP_CIPHER *c = EVP_aes_128_cbc();", ["AES-128"]),
    ("const EVP_CIPHER *c = EVP_des_ede3_cbc();", ["3DES"]),
    ("const EVP_CIPHER *c = EVP_rc4();", ["RC4"]),
    ("const EVP_MD *m = EVP_sha256();", ["SHA-256"]),
    ("const EVP_MD *m = EVP_md5();", ["MD5"]),
    ("const EVP_MD *m = EVP_sha3_256();", ["SHA-3"]),
    ("SHA256_Init(&ctx);", ["SHA-256"]),
    ("MD5(data, len, out);", ["MD5"]),
    ('const EVP_MD *m = EVP_get_digestbyname("sha1");', ["SHA-1"]),
    ("AES_set_encrypt_key(key, 128, &ks);", ["AES"]),
    ("DES_set_key(&k, &s);", ["DES"]),
    ('puts("RSA_new() and EVP_md5()");', []),
    ("int x = 1;", []),
]


@pytest.mark.parametrize(("text", "expected"), SHELL)
def test_shell(text, expected):
    assert labels("t.sh", text + "\n") == expected


@pytest.mark.parametrize(("text", "expected"), PYTHON)
def test_python(text, expected):
    assert labels("t.py", text) == expected


@pytest.mark.parametrize(("statement", "expected"), C)
def test_c(statement, expected):
    assert labels("t.c", c_code(statement)) == expected


def test_c_comments_are_ignored():
    text = "/* RSA_new(); */\n// EVP_md5();\nint x;\n"
    assert labels("t.c", text) == []


def test_headers_are_read_as_c():
    assert labels("t.h", "RSA *r = RSA_new();\n") == ["RSA"]


def test_every_detected_label_is_in_the_catalog():
    found = set()
    for text, _ in SHELL:
        found.update(labels("t.sh", text + "\n"))
    for text, _ in PYTHON:
        found.update(labels("t.py", text))
    for statement, _ in C:
        found.update(labels("t.c", c_code(statement)))
    assert found
    assert found <= set(CATALOG)


def test_one_use_per_line_and_algorithm():
    text = c_code("EVP_aes_256_gcm(); EVP_aes_256_cbc();")
    assert labels("t.c", text) == ["AES-256"]


def test_two_algorithms_on_different_lines_are_two_uses():
    text = "import hashlib\nhashlib.md5(b'a')\nhashlib.sha256(b'b')\n"
    assert labels("t.py", text) == ["MD5", "SHA-256"]


def test_use_records_path_line_and_snippet():
    [use] = inventory_text("keys/gen.sh", "echo hi\nopenssl genrsa 2048\n")
    assert (use.algorithm, use.path, use.line) == ("RSA", "keys/gen.sh", 2)
    assert "genrsa" in use.snippet


def test_build_inventory_orders_by_status_then_name():
    uses = [
        Use("MD5", "a", 1, ""),
        Use("RSA", "a", 2, ""),
        Use("AES-256", "a", 3, ""),
        Use("EC", "a", 4, ""),
    ]
    inventory = build_inventory(uses, 1)
    names = [entry.algorithm.name for entry in inventory.entries]
    assert names == ["EC", "RSA", "MD5", "AES-256"]
    assert inventory.files_scanned == 1


def test_build_inventory_groups_and_sorts_the_uses():
    uses = [
        Use("RSA", "b.sh", 1, ""),
        Use("RSA", "a.sh", 9, ""),
        Use("RSA", "a.sh", 2, ""),
    ]
    [entry] = build_inventory(uses, 2).entries
    assert [(u.path, u.line) for u in entry.uses] == [
        ("a.sh", 2),
        ("a.sh", 9),
        ("b.sh", 1),
    ]
