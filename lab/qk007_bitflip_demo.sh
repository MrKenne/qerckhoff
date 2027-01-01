#!/usr/bin/env bash
# EDUCATIONAL DEMO: QK007 - change an AES-CTR message without knowing the key.
# Educational only. Uses a throwaway key and a temporary folder.
# Needs: openssl, xxd, dd (all present on Kali).
# The fix (encrypt-then-MAC) is shown by: python -m qerckhoff.demo_bitflip
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# flip <file> <offset> <xor-byte-in-hex>: XOR one byte of a file.
flip() {
    local orig flipped
    orig=$(xxd -s "$2" -l 1 -p "$1")
    flipped=$(printf '%02x' $(( 0x$orig ^ 0x$3 )))
    printf "\\x$flipped" | dd of="$1" bs=1 seek="$2" conv=notrunc status=none
}

key=$(openssl rand -hex 16)
iv=$(openssl rand -hex 16)
printf 'PAY ALICE 0100 EUR\n' > msg.txt

echo "== 1. Alice encrypts (AES-128-CTR, no MAC)"
openssl enc -aes-128-ctr -K "$key" -iv "$iv" -in msg.txt -out msg.enc

echo "== 2. Mallory flips one ciphertext byte (she never sees the key)"
# The first '0' of "0100" is at offset 10. '0' XOR '9' = 0x09.
flip msg.enc 10 09

echo "== 3. Bob decrypts the tampered file: no error, no warning"
openssl enc -d -aes-128-ctr -K "$key" -iv "$iv" -in msg.enc
