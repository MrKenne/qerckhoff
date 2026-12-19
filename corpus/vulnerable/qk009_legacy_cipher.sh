#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK009

# Problem: 3DES uses small 64-bit blocks and is deprecated; single DES and RC4
# are broken outright.
openssl enc -des-ede3-cbc -pbkdf2 -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD