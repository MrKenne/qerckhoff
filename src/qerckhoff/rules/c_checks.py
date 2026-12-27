"""Checks for C code.

They sit in one table (rule id -> function) so that the rule classes stay
as they were. QK008 reads C through its own check_source() hook instead.
"""

import re
from collections.abc import Callable, Iterator, Sequence

from qerckhoff.core.finding import Finding
from qerckhoff.core.rule import Rule
from qerckhoff.frontends.c import CCall

# Calls whose first (0) or second (1) argument is an algorithm name.
_CIPHER_BY_NAME = {"EVP_get_cipherbyname": 0, "EVP_CIPHER_fetch": 1}
_HASH_BY_NAME = {"EVP_get_digestbyname": 0, "EVP_MD_fetch": 1}


def _canonical(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "")


def _name_argument(call: CCall, table: dict[str, int]) -> str | None:
    index = table.get(call.name)
    return None if index is None else call.str_arg(index)


# --- QK001: ECB ------------------------------------------------------------

_ECB_EVP = re.compile(r"^EVP_[a-z0-9_]+_ecb$")
_ECB_LOWLEVEL = re.compile(r"^[A-Z0-9]+_ecb[0-9]*_encrypt$")
_ECB_NAME = re.compile(r"(^|[-_])ecb$", re.IGNORECASE)


def _qk001(rule: Rule, path: str, calls: Sequence[CCall]) -> Iterator[Finding]:
    for call in calls:
        hit = bool(_ECB_EVP.match(call.name) or _ECB_LOWLEVEL.match(call.name))
        if not hit:
            value = _name_argument(call, _CIPHER_BY_NAME)
            hit = value is not None and bool(_ECB_NAME.search(value))
        if hit:
            yield rule.finding(
                "ECB mode encrypts equal blocks to equal output and leaks "
                "patterns; use GCM, or CBC with a random IV.",
                path,
                call.line,
                call.source,
            )


# --- QK006: MD4, MD5, SHA-1 ------------------------------------------------

_WEAK_HASHES = {"MD4": "MD4", "MD5": "MD5", "SHA1": "SHA-1"}
_WEAK_CALLS = {
    name: label
    for base, label in _WEAK_HASHES.items()
    for name in (
        base,
        base + "_Init",
        base + "_Update",
        base + "_Final",
        "EVP_" + base.lower(),
    )
}
_WEAK_NAMES = {"md4": "MD4", "md5": "MD5", "sha1": "SHA-1"}


def _weak_hash(call: CCall) -> str | None:
    label = _WEAK_CALLS.get(call.name)
    if label is not None:
        return label
    value = _name_argument(call, _HASH_BY_NAME)
    return None if value is None else _WEAK_NAMES.get(_canonical(value))


def _qk006(rule: Rule, path: str, calls: Sequence[CCall]) -> Iterator[Finding]:
    for call in calls:
        label = _weak_hash(call)
        if label is not None:
            yield rule.finding(
                f"{label} is broken for collision resistance; "
                "use SHA-256 or stronger.",
                path,
                call.line,
                call.source,
            )


# --- QK007: modes without authentication -----------------------------------

_MODE = re.compile(r"^EVP_[a-z0-9_]+_(cbc|ctr|cfb\d*|ofb)$")
_AEAD = re.compile(r"^EVP_[a-z0-9_]+_(gcm|ccm|ocb|siv)$")
_INTEGRITY_CALLS = frozenset(
    {
        "EVP_chacha20_poly1305",
        "HMAC",
        "HMAC_Init_ex",
        "HMAC_CTX_new",
        "EVP_MAC_fetch",
        "EVP_MAC_CTX_new",
        "CMAC_Init",
    }
)


def _gives_integrity(call: CCall) -> bool:
    return call.name in _INTEGRITY_CALLS or bool(_AEAD.match(call.name))


def _qk007(rule: Rule, path: str, calls: Sequence[CCall]) -> Iterator[Finding]:
    if any(_gives_integrity(call) for call in calls):
        return
    for call in calls:
        match = _MODE.match(call.name)
        if match:
            yield rule.finding(
                f"{match.group(1).upper()} mode hides the data but does not "
                "detect changes; add a MAC or use EVP_aes_256_gcm().",
                path,
                call.line,
                call.source,
            )


# --- QK009: DES, 3DES, RC4, RC2 --------------------------------------------

_LEGACY_BY_NAME = (
    (re.compile(r"^(des-ede|des3|3des)"), "3DES"),
    (re.compile(r"^desx?(-|$)"), "DES"),
    (re.compile(r"^rc4"), "RC4"),
    (re.compile(r"^rc2"), "RC2"),
)
_LEGACY_BY_CALL = (
    (re.compile(r"^(EVP_des_ede|DES_ede)"), "3DES"),
    (re.compile(r"^(EVP_desx?(_|$)|DES_)"), "DES"),
    (re.compile(r"^(EVP_rc4|RC4)(_|$)"), "RC4"),
    (re.compile(r"^(EVP_rc2|RC2)(_|$)"), "RC2"),
)


def _first_match(
    table: tuple[tuple[re.Pattern[str], str], ...], value: str
) -> str | None:
    for pattern, label in table:
        if pattern.match(value):
            return label
    return None


def _legacy_cipher(call: CCall) -> str | None:
    label = _first_match(_LEGACY_BY_CALL, call.name)
    if label is not None:
        return label
    value = _name_argument(call, _CIPHER_BY_NAME)
    return None if value is None else _first_match(_LEGACY_BY_NAME, value.lower())


def _qk009(rule: Rule, path: str, calls: Sequence[CCall]) -> Iterator[Finding]:
    for call in calls:
        label = _legacy_cipher(call)
        if label is not None:
            yield rule.finding(
                f"{label} is a legacy cipher; use AES-256, for example "
                "EVP_aes_256_gcm().",
                path,
                call.line,
                call.source,
            )


_CHECKS: dict[str, Callable[[Rule, str, Sequence[CCall]], Iterator[Finding]]] = {
    "QK001": _qk001,
    "QK006": _qk006,
    "QK007": _qk007,
    "QK009": _qk009,
}


def check_c(rule: Rule, path: str, calls: Sequence[CCall]) -> Iterator[Finding]:
    """Run the C check of `rule`, if it has one."""
    check = _CHECKS.get(rule.rule_id)
    if check is not None:
        yield from check(rule, path, calls)
