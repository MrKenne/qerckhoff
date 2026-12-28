"""The algorithm catalog and the name normalisers."""

import pytest

from qerckhoff.catalog import (
    CATALOG,
    STATUS_NOTES,
    STATUS_ORDER,
    STATUS_TITLES,
    any_label,
    cipher_label,
    hash_label,
    public_key_label,
)

PUBLIC = [
    ("RSA", "RSA"),
    ("rsa:2048", "RSA"),
    ("rsa-pss", "RSA"),
    ("RSA_PSS", "RSA"),
    ("-rsa", "RSA"),
    ("EC", "EC"),
    ("ECC", "EC"),
    ("ecdsa", "EC"),
    ("ecdsa-sk", "EC"),
    ("ED25519", "Ed25519"),
    ("ed25519-sk", "Ed25519"),
    ("X25519", "X25519"),
    ("DH", "DH"),
    ("DSA", "DSA"),
]
CIPHERS = [
    ("aes-256-cbc", "AES-256"),
    ("-aes-128-ecb", "AES-128"),
    ("AES256", "AES-256"),
    ("aes_192_cfb", "AES-192"),
    ("chacha20-poly1305", "ChaCha20"),
    ("des3", "3DES"),
    ("des-ede3-cbc", "3DES"),
    ("DES_EDE3_CBC", "3DES"),
    ("des-cbc", "DES"),
    ("des", "DES"),
    ("desx", "DES"),
    ("rc4", "RC4"),
    ("rc4-40", "RC4"),
    ("rc2-cbc", "RC2"),
]
HASHES = [
    ("md5", "MD5"),
    ("MD4", "MD4"),
    ("sha1", "SHA-1"),
    ("SHA-1", "SHA-1"),
    ("-sha256", "SHA-256"),
    ("SHA512", "SHA-512"),
    ("sha-384", "SHA-384"),
    ("sha3_256", "SHA-3"),
    ("SHA3-512", "SHA-3"),
]


@pytest.mark.parametrize(("name", "label"), PUBLIC)
def test_public_key_label(name, label):
    assert public_key_label(name) == label


@pytest.mark.parametrize("name", ["aes-256-cbc", "sha256", "rsa2048", "", "foo"])
def test_public_key_label_ignores_other_names(name):
    assert public_key_label(name) is None


@pytest.mark.parametrize(("name", "label"), CIPHERS)
def test_cipher_label(name, label):
    assert cipher_label(name) == label


@pytest.mark.parametrize("name", ["aes", "aes-512", "descr", "sha256", "rsa", ""])
def test_cipher_label_ignores_other_names(name):
    assert cipher_label(name) is None


@pytest.mark.parametrize(("name", "label"), HASHES)
def test_hash_label(name, label):
    assert hash_label(name) == label


@pytest.mark.parametrize("name", ["sha", "sha2", "md2", "aes-256-cbc", "sha224", ""])
def test_hash_label_ignores_other_names(name):
    assert hash_label(name) is None


def test_any_label_tries_every_kind():
    assert any_label("RSA") == "RSA"
    assert any_label("AES-256-CBC") == "AES-256"
    assert any_label("SHA256") == "SHA-256"
    assert any_label("nothing") is None


def test_every_label_the_normalisers_return_is_in_the_catalog():
    labels = {label for _, label in PUBLIC + CIPHERS + HASHES}
    assert labels <= set(CATALOG)


def test_catalog_names_match_their_keys():
    assert all(key == value.name for key, value in CATALOG.items())


def test_every_status_has_a_title_and_a_note():
    assert set(STATUS_TITLES) == set(STATUS_ORDER) == set(STATUS_NOTES)
    assert {algorithm.status for algorithm in CATALOG.values()} <= set(STATUS_ORDER)


def test_public_key_algorithms_are_quantum_vulnerable():
    for name in ("RSA", "DSA", "DH", "EC", "Ed25519", "X25519"):
        assert CATALOG[name].status == "quantum-vulnerable"


def test_broken_and_safe_examples():
    assert CATALOG["MD5"].status == "already-broken"
    assert CATALOG["3DES"].status == "already-broken"
    assert CATALOG["AES-128"].status == "reduced-margin"
    assert CATALOG["AES-256"].status == "ok"
    assert CATALOG["AES"].status == "check-key-size"
