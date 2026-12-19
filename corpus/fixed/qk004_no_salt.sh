#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK004

# Fix: use a random salt (the default; -salt just makes it explicit).
openssl enc -aes-256-cbc -pbkdf2 -salt -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD