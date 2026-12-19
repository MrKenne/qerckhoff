#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK003

# Problem: anyone who can read this script can read the key.
# (The key below is a dummy counting pattern, not a real secret.)
IV_HEX=$(openssl rand -hex 16)
openssl enc -aes-256-cbc -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -iv "$IV_HEX" -in notes.txt -out notes.enc
echo "$IV_HEX" > notes.iv