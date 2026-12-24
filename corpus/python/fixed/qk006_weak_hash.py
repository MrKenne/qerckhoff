# EDUCATIONAL SAMPLE: the fixed twin of the weak-hash example.
# qerckhoff-target: QK006
import hashlib


def fingerprint(data: bytes) -> str:
    # This used to call the broken MD5; SHA-256 is the safe choice.
    return hashlib.sha256(data).hexdigest()
