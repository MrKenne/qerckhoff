#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK005

# Fix: PBKDF2 with many iterations makes every password guess slow.
openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD