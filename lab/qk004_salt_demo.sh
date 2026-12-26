#!/usr/bin/env bash
# EDUCATIONAL DEMO: what the salt does in password-based encryption (QK004).
# Needs bash, openssl, cmp and head. The password is a demo value.
# Static check: qerckhoff scan lab/qk004_salt_demo.sh
set -eu

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export DEMO_PASSWORD="correct horse battery staple"
printf 'the same file, encrypted twice' > "$work/plain.txt"

echo "Without a salt (-nosalt)"
openssl enc -aes-256-cbc -pbkdf2 -nosalt -in "$work/plain.txt" -out "$work/n1.bin" -pass env:DEMO_PASSWORD
openssl enc -aes-256-cbc -pbkdf2 -nosalt -in "$work/plain.txt" -out "$work/n2.bin" -pass env:DEMO_PASSWORD
if cmp -s "$work/n1.bin" "$work/n2.bin"; then
    echo "The two files are identical: same password gives the same key and IV."
else
    echo "The two files differ."
fi

echo
echo "With the default random salt"
openssl enc -aes-256-cbc -pbkdf2 -in "$work/plain.txt" -out "$work/s1.bin" -pass env:DEMO_PASSWORD
openssl enc -aes-256-cbc -pbkdf2 -in "$work/plain.txt" -out "$work/s2.bin" -pass env:DEMO_PASSWORD
if cmp -s "$work/s1.bin" "$work/s2.bin"; then
    echo "The two files are identical."
else
    echo "The two files differ: every run derives a different key and IV."
fi
printf 'A salted file starts with the text: '
head -c 8 "$work/s1.bin"
echo
