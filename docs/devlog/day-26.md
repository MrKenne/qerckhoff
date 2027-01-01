# Day 26: Bit-flip demo

## Built
- `src/qerckhoff/demo_bitflip.py`: a dependency-free demo. A toy keystream
  cipher is modified without the key, and an encrypt-then-MAC version rejects
  the same change. Run with `python -m qerckhoff.demo_bitflip`.
- `lab/qk007_bitflip_demo.sh`: the same attack on real `openssl enc
  -aes-128-ctr`, for Kali.
- `tests/test_demo_bitflip.py`: round trips, exact tampering, and a loop that
  changes every byte of a sealed message.

## Learned
- Stream-like modes (CTR, CFB, OFB) give ciphertext = plaintext XOR keystream,
  so XORing the ciphertext with (old XOR new) changes the plaintext the same
  way, without the key.
- Encrypt-then-MAC needs the MAC to cover the nonce as well as the ciphertext,
  and the MAC must be checked before decrypting. `hmac.compare_digest` avoids
  timing leaks.
- Use separate keys for encryption and for the MAC.

## Stuck on
- Nothing blocking. The shell demo needs `xxd`, and I could only test it on
  Kali.

## Limits
- The Python cipher is a toy and is not AES.
- The demo shows one attack (known plaintext position). It is not a general
  attack tool.
- Padding oracles against CBC are not covered.
- The shell demo shows only the attack. The lab tests require each script to trigger its own rule, and a MAC in the same file silences QK007. The fix is in the Python demo.

## Next
- Day 27: MkDocs documentation site.
