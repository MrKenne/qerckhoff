# EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
# qerckhoff-target: QK006
import hashlib


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
