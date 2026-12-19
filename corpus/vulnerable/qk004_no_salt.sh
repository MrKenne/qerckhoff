#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK004

# Problem: without a salt, the same password always derives the same key,
# which makes precomputed password guessing possible.
openssl enc -aes-256-cbc -pbkdf2 -nosalt -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD