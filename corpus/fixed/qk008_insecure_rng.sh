#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK008

# Fix: ask OpenSSL for random bytes from the operating system's secure generator.
KEY_HEX=$(openssl rand -hex 32)
IV_HEX=$(openssl rand -hex 16)
openssl enc -aes-256-cbc -K "$KEY_HEX" -iv "$IV_HEX" -in notes.txt -out notes.enc
echo "$IV_HEX" > notes.iv