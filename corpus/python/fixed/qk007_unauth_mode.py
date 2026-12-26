# EDUCATIONAL SAMPLE: the fixed twin of the unauthenticated-mode example.
# qerckhoff-target: QK007
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, data, None)
