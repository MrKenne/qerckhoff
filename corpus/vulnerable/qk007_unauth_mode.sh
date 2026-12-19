#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK007

# Problem: CTR hides the data but does not detect changes. Anyone can flip bits
# in notes.enc and the same bits flip in the decrypted text, with no error.
openssl enc -aes-256-ctr -pbkdf2 -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD