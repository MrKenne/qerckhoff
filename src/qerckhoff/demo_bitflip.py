"""Bit-flip demo: why encryption without authentication is not enough.

Standard library only. The cipher here is a toy: a keystream built from
SHA-256 in counter mode, XORed with the data. AES-CTR, AES-CFB and AES-OFB
work the same way (ciphertext = plaintext XOR keystream), so they share the
weakness shown below. Never use this toy cipher for anything real.

Run it with:  python -m qerckhoff.demo_bitflip
"""

import argparse
import hashlib
import hmac
import os
import sys
from dataclasses import dataclass

MESSAGE = b"PAY ALICE 0100 EUR"
OLD = b"0100"
NEW = b"9100"
NONCE_SIZE = 16
TAG_SIZE = 32


def keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Stretch key and nonce into `length` pseudo-random bytes."""
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(8, "big"))
        blocks += block.digest()
        counter += 1
    return bytes(blocks[:length])


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("inputs must have the same length")
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    return xor_bytes(data, keystream(key, nonce, len(data)))


def decrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    return xor_bytes(data, keystream(key, nonce, len(data)))


def tamper(ciphertext: bytes, offset: int, old: bytes, new: bytes) -> bytes:
    """Change known plaintext `old` into `new` without knowing the key.

    XOR the ciphertext with (old XOR new). After decryption the same bytes
    are changed in the plaintext and nothing else.
    """
    if len(old) != len(new):
        raise ValueError("old and new must have the same length")
    if offset < 0 or offset + len(old) > len(ciphertext):
        raise ValueError("the change falls outside the ciphertext")
    changed = bytearray(ciphertext)
    for index, delta in enumerate(xor_bytes(old, new)):
        changed[offset + index] ^= delta
    return bytes(changed)


def _subkeys(key: bytes) -> tuple[bytes, bytes]:
    """Separate keys for encrypting and for the MAC."""
    enc_key = hashlib.sha256(b"enc" + key).digest()
    mac_key = hashlib.sha256(b"mac" + key).digest()
    return enc_key, mac_key


def seal(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """Encrypt, then MAC the nonce and ciphertext. Returns nonce+ct+tag."""
    enc_key, mac_key = _subkeys(key)
    ciphertext = encrypt(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce + ciphertext + tag


def open_sealed(key: bytes, blob: bytes) -> bytes:
    """Check the MAC first, and decrypt only if it matches."""
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("message too short")
    enc_key, mac_key = _subkeys(key)
    nonce = blob[:NONCE_SIZE]
    ciphertext = blob[NONCE_SIZE:-TAG_SIZE]
    tag = blob[-TAG_SIZE:]
    expected = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed: the message was modified")
    return decrypt(enc_key, nonce, ciphertext)


@dataclass(frozen=True)
class DemoResult:
    offset: int
    ciphertext: bytes
    tampered: bytes
    unprotected_plaintext: bytes
    rejected: bool
    error: str


def run_demo(key: bytes | None = None, nonce: bytes | None = None) -> DemoResult:
    """Run both halves of the demo and return what happened."""
    key = key if key is not None else os.urandom(32)
    nonce = nonce if nonce is not None else os.urandom(NONCE_SIZE)
    offset = MESSAGE.index(OLD)

    ciphertext = encrypt(key, nonce, MESSAGE)
    tampered = tamper(ciphertext, offset, OLD, NEW)
    unprotected = decrypt(key, nonce, tampered)

    sealed = seal(key, nonce, MESSAGE)
    sealed_tampered = tamper(sealed, NONCE_SIZE + offset, OLD, NEW)
    try:
        open_sealed(key, sealed_tampered)
    except ValueError as exc:
        rejected, error = True, str(exc)
    else:
        rejected, error = False, ""
    return DemoResult(offset, ciphertext, tampered, unprotected, rejected, error)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m qerckhoff.demo_bitflip",
        description="Show why unauthenticated encryption can be modified.",
    )
    parser.parse_args(argv)
    result = run_demo()

    print("Bit-flip demo (toy keystream cipher; AES-CTR has the same weakness)")
    print()
    print(f"1. Alice encrypts:      {MESSAGE!r}")
    print(f"   ciphertext:          {result.ciphertext.hex()}")
    print()
    print("2. Mallory never sees the key. She knows the message format, so she")
    print(f"   XORs ciphertext bytes {result.offset}-{result.offset + len(OLD) - 1}"
          f" with ({OLD!r} XOR {NEW!r}).")
    print(f"   tampered ciphertext: {result.tampered.hex()}")
    print()
    print("3. Bob decrypts WITHOUT a MAC:")
    print(f"   {result.unprotected_plaintext!r}  <- accepted, no error")
    print()
    print("4. Same attack against encrypt-then-MAC (HMAC-SHA256):")
    if result.rejected:
        print(f"   rejected: {result.error}")
    else:
        print("   NOT rejected (this should never happen)")
    expected = MESSAGE.replace(OLD, NEW)
    ok = result.unprotected_plaintext == expected and result.rejected
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
