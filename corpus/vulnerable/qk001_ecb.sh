#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK001

# Problem: ECB turns equal plaintext blocks into equal ciphertext blocks,
# so patterns in the data show through the encryption.
openssl enc -aes-256-ecb -pbkdf2 -in picture.bmp -out picture.enc -pass env:DEMO_PASSWORD