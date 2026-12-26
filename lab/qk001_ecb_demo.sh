#!/usr/bin/env bash
# EDUCATIONAL DEMO: why ECB mode leaks patterns (Qerckhoff rule QK001).
# Needs bash, openssl, od, sort, wc and tr. The key below is a demo value.
# Static check: qerckhoff scan lab/qk001_ecb_demo.sh
set -eu

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

key="000102030405060708090a0b0c0d0e0f"
iv="$(openssl rand -hex 16)"

# Three identical 16-byte blocks in a row.
printf 'ATTACK AT DAWN!!ATTACK AT DAWN!!ATTACK AT DAWN!!' > "$work/plain.txt"

summary() {
    total="$(od -An -tx1 -w16 -v "$1" | wc -l | tr -d ' ')"
    distinct="$(od -An -tx1 -w16 -v "$1" | sort -u | wc -l | tr -d ' ')"
    echo "$total blocks, $distinct different"
}

echo "ECB: every block is encrypted on its own"
openssl enc -aes-128-ecb -K "$key" -in "$work/plain.txt" -out "$work/ecb.bin"
od -An -tx1 -w16 -v "$work/ecb.bin"
summary "$work/ecb.bin"

echo
echo "CBC with a fresh random IV: same key, same plaintext"
openssl enc -aes-128-cbc -K "$key" -iv "$iv" -in "$work/plain.txt" -out "$work/cbc.bin"
od -An -tx1 -w16 -v "$work/cbc.bin"
summary "$work/cbc.bin"

echo
echo "In ECB the first three blocks are equal, so the repetition is visible."
echo "Only the mode changed between the two runs."
