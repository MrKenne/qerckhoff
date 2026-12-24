# EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
# qerckhoff-target: QK009
from Crypto.Cipher import DES


def encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return cipher.encrypt(data)
