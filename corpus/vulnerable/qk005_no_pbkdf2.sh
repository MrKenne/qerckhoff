#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK005

# Problem: without -pbkdf2, openssl enc uses an old, weak password-to-key
# method with a single hash round.
openssl enc -aes-256-cbc -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD