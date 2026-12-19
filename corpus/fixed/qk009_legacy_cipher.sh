#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK009

# Fix: AES has a 128-bit block size and is the standard choice.
openssl enc -aes-256-cbc -pbkdf2 -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD