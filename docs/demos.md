# Demos

Each rule that matters has a small runnable demo. The shell demos live in the
`lab/` folder and are meant for Kali or any Linux with OpenSSL. They use
throwaway keys and a temporary folder.

| Demo | Rule | Shows |
| --- | --- | --- |
| `lab/qk001_ecb_demo.sh` | QK001 | ECB leaks patterns: identical blocks, identical ciphertext |
| `lab/qk002_static_iv_demo.sh` | QK002 | A reused IV reveals that two messages share a prefix |
| `lab/qk004_salt_demo.sh` | QK004 | Without a salt, the same password gives the same output |
| `lab/qk007_bitflip_demo.sh` | QK007 | AES-CTR ciphertext changed without the key |

Run one with `bash lab/qk001_ecb_demo.sh`. The test suite checks that every
lab script triggers its own rule when scanned.

## Bit-flip demo (runs anywhere)

```powershell
python -m qerckhoff.demo_bitflip
```

It encrypts `PAY ALICE 0100 EUR` with a toy keystream cipher. An attacker who
never sees the key changes the ciphertext, and the receiver decrypts
`PAY ALICE 9100 EUR` with no error. The same change against encrypt-then-MAC
(HMAC-SHA256) is rejected before anything is decrypted.

CTR, CFB and OFB are also "plaintext XOR keystream", so they share this
weakness. In CBC the flip is less clean: it garbles one block and flips the
same bit in the next, which an attacker can still use. The fix is an
authenticated mode such as AES-GCM, or a MAC that is checked before decrypting.
See rule QK007 in the [rule list](rules.md).
