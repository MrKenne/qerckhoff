# EDUCATIONAL SAMPLE: the fixed twin of the legacy-cipher example.
# qerckhoff-target: QK009
from Crypto.Cipher import AES


def encrypt(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext
