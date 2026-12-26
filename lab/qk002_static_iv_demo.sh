#!/usr/bin/env bash
# EDUCATIONAL DEMO: what a fixed IV gives away (Qerckhoff rule QK002).
# Needs bash, openssl, head, od and tr. The key below is a demo value.
# Static check: qerckhoff scan lab/qk002_static_iv_demo.sh
set -eu

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

key="000102030405060708090a0b0c0d0e0f"

# Two different messages that start with the same 16 bytes.
printf 'ATTACK AT DAWN!!first message' > "$work/m1.txt"
printf 'ATTACK AT DAWN!!second message' > "$work/m2.txt"

first_block() {
    head -c 16 "$1" | od -An -tx1 | tr -d ' \n'
}

echo "Fixed IV (the mistake)"
openssl enc -aes-128-cbc -K "$key" -iv 00000000000000000000000000000000 -in "$work/m1.txt" -out "$work/s1.bin"
openssl enc -aes-128-cbc -K "$key" -iv 00000000000000000000000000000000 -in "$work/m2.txt" -out "$work/s2.bin"
echo "message 1, first block: $(first_block "$work/s1.bin")"
echo "message 2, first block: $(first_block "$work/s2.bin")"
if [ "$(first_block "$work/s1.bin")" = "$(first_block "$work/s2.bin")" ]; then
    echo "Equal: an observer learns that both messages start the same way."
fi

echo
echo "Fresh random IV for every message (the fix)"
iv1="$(openssl rand -hex 16)"
iv2="$(openssl rand -hex 16)"
openssl enc -aes-128-cbc -K "$key" -iv "$iv1" -in "$work/m1.txt" -out "$work/f1.bin"
openssl enc -aes-128-cbc -K "$key" -iv "$iv2" -in "$work/m2.txt" -out "$work/f2.bin"
echo "message 1, first block: $(first_block "$work/f1.bin")"
echo "message 2, first block: $(first_block "$work/f2.bin")"
if [ "$(first_block "$work/f1.bin")" != "$(first_block "$work/f2.bin")" ]; then
    echo "Different: nothing is learned from the start of the messages."
fi
