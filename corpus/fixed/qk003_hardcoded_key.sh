#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK003

# Fix: the key comes from the environment (or a secrets manager), not from the script.
KEY_HEX="${DEMO_KEY_HEX:?set DEMO_KEY_HEX to 64 hex characters}"
IV_HEX=$(openssl rand -hex 16)
openssl enc -aes-256-cbc -K "$KEY_HEX" -iv "$IV_HEX" -in notes.txt -out notes.enc
echo "$IV_HEX" > notes.iv