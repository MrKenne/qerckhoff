"""Find the cryptography a file uses and group it into an inventory."""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from qerckhoff.catalog import (
    CATALOG,
    STATUS_ORDER,
    Algorithm,
    any_label,
    cipher_label,
    cipher_or_hash_label,
    hash_label,
    public_key_label,
)
from qerckhoff.frontends.c import C_SUFFIXES, CCall, parse_c
from qerckhoff.frontends.python import PyCall, parse_python
from qerckhoff.frontends.shell import ShellCommand, parse_shell


@dataclass(frozen=True)
class Use:
    """One place where an algorithm is used."""

    algorithm: str
    path: str
    line: int
    snippet: str


@dataclass(frozen=True)
class Entry:
    algorithm: Algorithm
    uses: tuple[Use, ...]


@dataclass(frozen=True)
class Inventory:
    entries: tuple[Entry, ...]
    files_scanned: int


# --- shell ----------------------------------------------------------------
_OPENSSL_KEY_COMMANDS = {
    "genrsa": "RSA",
    "rsa": "RSA",
    "rsautl": "RSA",
    "gendsa": "DSA",
    "dsa": "DSA",
    "dsaparam": "DSA",
    "dhparam": "DH",
    "gendh": "DH",
    "dh": "DH",
    "ecparam": "EC",
    "ec": "EC",
}
_KEY_OPTIONS = ("-algorithm", "-newkey")
_HASH_OPTIONS = ("-md", "-digest")


def _add(
    labels: set[str],
    lookup: Callable[[str], str | None],
    value: str | None,
) -> None:
    if value is None:
        return
    label = lookup(value)
    if label is not None:
        labels.add(label)


def _shell_labels(command: ShellCommand) -> set[str]:
    labels: set[str] = set()
    program = (command.program or "").rsplit("/", 1)[-1].lower()
    if program == "ssh-keygen":
        _add(labels, public_key_label, command.option_value("-t"))
    elif program.endswith("sum"):  # md5sum, sha256sum
        _add(labels, hash_label, program[:-3])
    if not command.is_openssl:
        return labels
    subcommand = command.subcommand or ""
    key = _OPENSSL_KEY_COMMANDS.get(subcommand)
    if key is not None:
        labels.add(key)
    for option in _KEY_OPTIONS:
        _add(labels, public_key_label, command.option_value(option))
    for option in _HASH_OPTIONS:
        _add(labels, hash_label, command.option_value(option))
    names = [subcommand] + [word for word in command.words if word.startswith("-")]
    for name in names:
        _add(labels, cipher_or_hash_label, name)
    return labels


# --- Python ---------------------------------------------------------------
_HAZMAT = "cryptography.hazmat.primitives."
_KEY_FUNCTIONS = frozenset(
    {
        "generate_private_key",
        "generate_parameters",
        "generate",
        "derive_private_key",
        "import_key",
        "construct",
    }
)
_CIPHER_CLASSES = {
    "AES": "AES",
    "AESGCM": "AES",
    "AESCCM": "AES",
    "AESOCB3": "AES",
    "AESSIV": "AES",
    "ChaCha20": "ChaCha20",
    "ChaCha20Poly1305": "ChaCha20",
    "DES": "DES",
    "DES3": "3DES",
    "TripleDES": "3DES",
    "ARC4": "RC4",
    "ARC2": "RC2",
}
_HASH_BY_NAME = frozenset({"new", "pbkdf2_hmac"})


def _after(name: str, prefix: str) -> str | None:
    return name[len(prefix) :] if name.startswith(prefix) else None


def _python_label(call: PyCall) -> str | None:
    name = call.name
    if name == "rsa.newkeys":
        return "RSA"
    key_prefixes = (
        _HAZMAT + "asymmetric.",
        "Crypto.PublicKey.",
        "Cryptodome.PublicKey.",
    )
    for prefix in key_prefixes:
        rest = _after(name, prefix)
        if rest is not None:
            module, _, tail = rest.partition(".")
            if tail.rsplit(".", 1)[-1] in _KEY_FUNCTIONS:
                return public_key_label(module)
            return None
    for prefix in (_HAZMAT + "ciphers.algorithms.", _HAZMAT + "ciphers.aead."):
        rest = _after(name, prefix)
        if rest is not None:
            return _CIPHER_CLASSES.get(rest) or cipher_label(rest)
    for prefix in ("Crypto.Cipher.", "Cryptodome.Cipher."):
        rest = _after(name, prefix)
        if rest is not None:
            module, _, tail = rest.partition(".")
            return _CIPHER_CLASSES.get(module) if tail == "new" else None
    for prefix in ("Crypto.Hash.", "Cryptodome.Hash."):
        rest = _after(name, prefix)
        if rest is not None:
            module, _, tail = rest.partition(".")
            return hash_label(module) if tail == "new" else None
    rest = _after(name, _HAZMAT + "hashes.")
    if rest is not None:
        return hash_label(rest)
    rest = _after(name, "hashlib.")
    if rest is not None:
        label = hash_label(rest)
        if label is None and rest in _HASH_BY_NAME:
            value = call.str_arg(0)
            if value is not None:
                return hash_label(value)
        return label
    return None


# --- C --------------------------------------------------------------------
_C_PUBLIC = {
    "RSA": (
        "RSA_generate_key_ex",
        "RSA_generate_key",
        "RSA_new",
        "RSA_public_encrypt",
        "RSA_private_encrypt",
        "RSA_public_decrypt",
        "RSA_private_decrypt",
        "RSA_sign",
        "RSA_verify",
        "EVP_PKEY_CTX_set_rsa_keygen_bits",
    ),
    "DSA": (
        "DSA_generate_key",
        "DSA_generate_parameters_ex",
        "DSA_new",
        "DSA_sign",
        "DSA_verify",
    ),
    "DH": (
        "DH_generate_key",
        "DH_generate_parameters_ex",
        "DH_new",
        "DH_compute_key",
    ),
    "EC": (
        "EC_KEY_new_by_curve_name",
        "EC_KEY_generate_key",
        "ECDSA_sign",
        "ECDSA_verify",
        "ECDSA_do_sign",
        "ECDH_compute_key",
        "EVP_PKEY_CTX_set_ec_paramgen_curve_nid",
    ),
}
_C_CALLS = {name: label for label, names in _C_PUBLIC.items() for name in names}
# Calls that take the key type as an EVP_PKEY_* constant.
_C_KEY_BY_ID = frozenset(
    {
        "EVP_PKEY_CTX_new_id",
        "EVP_PKEY_new_raw_private_key",
        "EVP_PKEY_new_raw_public_key",
    }
)
_EVP_PKEY_ID = re.compile(r"\bEVP_PKEY_(RSA|DSA|DH|EC|ED25519|ED448|X25519|X448)\b")
# Calls whose first (0), second (1) or third (2) argument is a name string.
_C_NAME_ARGS = {
    "EVP_PKEY_CTX_new_from_name": 1,
    "EVP_PKEY_Q_keygen": 2,
    "EVP_get_cipherbyname": 0,
    "EVP_CIPHER_fetch": 1,
    "EVP_get_digestbyname": 0,
    "EVP_MD_fetch": 1,
}
_C_HASH_CALL = re.compile(r"(MD4|MD5|SHA1|SHA256|SHA384|SHA512)(_Init)?")


def _c_label(call: CCall) -> str | None:
    name = call.name
    label = _C_CALLS.get(name)
    if label is not None:
        return label
    if name in _C_KEY_BY_ID:
        text = " ".join([call.source, *map(str, call.args)])
        found = _EVP_PKEY_ID.search(text)
        return public_key_label(found.group(1)) if found else None
    if name.startswith("EVP_"):
        label = cipher_or_hash_label(name[4:])
        if label is not None:
            return label
    hit = _C_HASH_CALL.fullmatch(name)
    if hit:
        return hash_label(hit.group(1))
    if name == "RC4" or name.startswith("RC4_"):
        return "RC4"
    if name.startswith("DES_ede"):
        return "3DES"
    if name.startswith("DES_"):
        return "DES"
    if name.startswith("AES_"):
        return "AES"
    index = _C_NAME_ARGS.get(name)
    if index is not None:
        value = call.str_arg(index)
        if value is not None:
            return any_label(value)
    return None


# --- putting it together --------------------------------------------------
def inventory_text(path: str, text: str) -> list[Use]:
    """Every use of a known algorithm in one file, one per line and algorithm.

    A `.py` path is read as Python, `.c` and `.h` as C, anything else as shell.
    """
    suffix = Path(path).suffix.lower()
    hits: list[tuple[int, str, str]] = []
    if suffix == ".py":
        for py_call in parse_python(text):
            label = _python_label(py_call)
            if label is not None:
                hits.append((py_call.line, label, py_call.source))
    elif suffix in C_SUFFIXES:
        for c_call in parse_c(text):
            label = _c_label(c_call)
            if label is not None:
                hits.append((c_call.line, label, c_call.source))
    else:
        for command in parse_shell(text):
            for label in sorted(_shell_labels(command)):
                hits.append((command.line, label, command.source))
    seen: set[tuple[int, str]] = set()
    uses: list[Use] = []
    for line, label, snippet in hits:
        if (line, label) in seen:
            continue
        seen.add((line, label))
        uses.append(Use(label, path, line, snippet))
    return sorted(uses, key=lambda use: (use.line, use.algorithm))


def build_inventory(uses: Iterable[Use], files_scanned: int) -> Inventory:
    """Group the uses by algorithm; quantum-vulnerable ones come first."""
    grouped: dict[str, list[Use]] = {}
    for use in uses:
        grouped.setdefault(use.algorithm, []).append(use)
    rank = {status: index for index, status in enumerate(STATUS_ORDER)}
    entries = [
        Entry(CATALOG[name], tuple(sorted(items, key=lambda u: (u.path, u.line))))
        for name, items in grouped.items()
    ]
    entries.sort(key=lambda entry: (rank[entry.algorithm.status], entry.algorithm.name))
    return Inventory(tuple(entries), files_scanned)
