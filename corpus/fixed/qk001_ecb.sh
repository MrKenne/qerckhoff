#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK001

# Fix: CBC mixes the previous ciphertext block into the next one, so repeated
# blocks no longer look alike. (We no longer use ECB.)
openssl enc -aes-256-cbc -pbkdf2 -in picture.bmp -out picture.enc -pass env:DEMO_PASSWORD
