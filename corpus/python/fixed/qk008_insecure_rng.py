# EDUCATIONAL SAMPLE: the fixed twin of the insecure-RNG example.
# qerckhoff-target: QK008
import secrets


def make_key() -> bytes:
    key = secrets.token_bytes(32)
    return key
