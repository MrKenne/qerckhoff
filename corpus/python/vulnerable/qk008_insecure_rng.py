# EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
# qerckhoff-target: QK008
import random


def make_key() -> bytes:
    key = bytes(random.randrange(256) for _ in range(32))
    return key
