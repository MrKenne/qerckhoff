"""What Qerckhoff knows about the algorithms it can recognise."""

import re
from dataclasses import dataclass

QUANTUM = "quantum-vulnerable"
BROKEN = "already-broken"
REDUCED = "reduced-margin"
CHECK = "check-key-size"
OK = "ok"

STATUS_ORDER = (QUANTUM, BROKEN, REDUCED, CHECK, OK)

STATUS_TITLES = {
    QUANTUM: "Quantum-vulnerable (QK010)",
    BROKEN: "Already broken (see QK006 and QK009)",
    REDUCED: "Reduced margin",
    CHECK: "Key size not visible",
    OK: "No known problem",
}

STATUS_NOTES = {
    QUANTUM: (
        "Shor's algorithm would break these on a large quantum computer, and "
        "data recorded today could be opened later. Post-quantum "
        "replacements: ML-KEM for key exchange, ML-DSA for signatures."
    ),
    BROKEN: (
        "Weak against ordinary computers already. Replace them whatever "
        "happens to quantum computing."
    ),
    REDUCED: (
        "Grover's algorithm roughly halves the effective key length. AES-128 "
        "is still widely accepted, but AES-256 is the conservative choice."
    ),
    CHECK: "The code does not show the key size. AES-256 is the safe choice.",
    OK: (
        "Ciphers with 192-bit or longer keys, and SHA-2 or SHA-3 hashes, "
        "keep a comfortable margin."
    ),
}


@dataclass(frozen=True)
class Algorithm:
    name: str
    kind: str  # "public-key", "cipher" or "hash"
    status: str


def _table(kind: str, status: str, *names: str) -> dict[str, Algorithm]:
    return {name: Algorithm(name, kind, status) for name in names}


CATALOG: dict[str, Algorithm] = {
    **_table(
        "public-key",
        QUANTUM,
        "RSA",
        "DSA",
        "DH",
        "EC",
        "Ed25519",
        "Ed448",
        "X25519",
        "X448",
    ),
    **_table("hash", BROKEN, "MD4", "MD5", "SHA-1"),
    **_table("hash", OK, "SHA-256", "SHA-384", "SHA-512", "SHA-3"),
    **_table("cipher", BROKEN, "DES", "3DES", "RC4", "RC2"),
    **_table("cipher", REDUCED, "AES-128"),
    **_table("cipher", OK, "AES-192", "AES-256", "ChaCha20"),
    **_table("cipher", CHECK, "AES"),
}

_PUBLIC_KEYS = {
    "rsa": "RSA",
    "rsa-pss": "RSA",
    "dsa": "DSA",
    "dh": "DH",
    "dhx": "DH",
    "ec": "EC",
    "ecc": "EC",
    "ecdsa": "EC",
    "ecdh": "EC",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
    "x25519": "X25519",
    "x448": "X448",
}
_AES = re.compile(r"aes-?(128|192|256)(-|$)")
_TRIPLE_DES = re.compile(r"(des-ede|des3|3des)")
_DES = re.compile(r"desx?(-|$)")
_SHA2 = re.compile(r"sha-?(256|384|512)")
_SHA3 = re.compile(r"sha3-(224|256|384|512)")


def _clean(name: str) -> str:
    """'-AES_256' -> 'aes-256': lower case, no leading dash, dashes only."""
    return name.strip().lower().lstrip("-").replace("_", "-")


def public_key_label(name: str) -> str | None:
    """'rsa:2048' -> 'RSA', 'ecdsa-sk' -> 'EC'."""
    value = _clean(name).split(":")[0].removesuffix("-sk")
    return _PUBLIC_KEYS.get(value)


def cipher_label(name: str) -> str | None:
    value = _clean(name)
    aes = _AES.match(value)
    if aes:
        return f"AES-{aes.group(1)}"
    if value.startswith("chacha20"):
        return "ChaCha20"
    if _TRIPLE_DES.match(value):
        return "3DES"
    if _DES.match(value):
        return "DES"
    if value.startswith("rc4"):
        return "RC4"
    if value.startswith("rc2"):
        return "RC2"
    return None


def hash_label(name: str) -> str | None:
    value = _clean(name)
    if value in ("md4", "md5"):
        return value.upper()
    if value in ("sha1", "sha-1"):
        return "SHA-1"
    sha2 = _SHA2.fullmatch(value)
    if sha2:
        return f"SHA-{sha2.group(1)}"
    if _SHA3.fullmatch(value):
        return "SHA-3"
    return None


def cipher_or_hash_label(name: str) -> str | None:
    return cipher_label(name) or hash_label(name)


def any_label(name: str) -> str | None:
    return public_key_label(name) or cipher_or_hash_label(name)
