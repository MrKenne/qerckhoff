#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK002

# Problem: a fixed IV means the same plaintext always produces the same
# ciphertext, which leaks information.
KEY_HEX="${DEMO_KEY_HEX:?set DEMO_KEY_HEX to 64 hex characters}"
openssl enc -aes-256-cbc -K "$KEY_HEX" -iv 00000000000000000000000000000000 -in notes.txt -out notes.enc