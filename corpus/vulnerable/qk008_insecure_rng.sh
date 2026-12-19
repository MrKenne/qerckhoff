#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK008

# Problem: $RANDOM is a simple generator (15 bits per call). It is fine for
# games but not for key material.
KEY_HEX=$(for _ in $(seq 32); do printf '%02x' $((RANDOM % 256)); done)
IV_HEX=$(openssl rand -hex 16)
openssl enc -aes-256-cbc -K "$KEY_HEX" -iv "$IV_HEX" -in notes.txt -out notes.enc
echo "$IV_HEX" > notes.iv