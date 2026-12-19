#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK007
set -euo pipefail

# Fix: encrypt, then add a MAC over the ciphertext (encrypt-then-MAC).
# "openssl enc" cannot do authenticated modes such as GCM, so the integrity
# check is a separate step.
MAC_KEY_HEX="${DEMO_MAC_KEY_HEX:?set DEMO_MAC_KEY_HEX to 64 hex characters}"
openssl enc -aes-256-cbc -pbkdf2 -in notes.txt -out notes.enc -pass env:DEMO_PASSWORD
openssl dgst -sha256 -mac HMAC -macopt hexkey:"$MAC_KEY_HEX" -out notes.mac notes.enc

# Before decrypting, check the MAC and stop if it does not match.
openssl dgst -sha256 -mac HMAC -macopt hexkey:"$MAC_KEY_HEX" -out notes.mac.check notes.enc
cmp -s notes.mac notes.mac.check || { echo "MAC check failed" >&2; exit 1; }
openssl enc -d -aes-256-cbc -pbkdf2 -in notes.enc -out notes.out -pass env:DEMO_PASSWORD