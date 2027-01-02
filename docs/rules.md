# Rules

Run `qerckhoff explain QK001` (and so on) for the full explanation of a rule.

| Rule | Flags | Why it matters |
| --- | --- | --- |
| QK001 | ECB mode | Identical plaintext blocks give identical ciphertext blocks, so patterns leak |
| QK002 | Static or reused IV | A reused IV breaks the guarantees of CBC and CTR |
| QK003 | Hardcoded key | Anyone with the code has the key |
| QK004 | No salt (`-nosalt`) | The same password always gives the same key, which helps precomputed attacks |
| QK005 | `openssl enc` without `-pbkdf2` | The old default key derivation is weak and fast to brute-force |
| QK006 | MD5 and SHA-1 (also MD4) | Collisions can be produced, so they are unsafe for signatures and integrity |
| QK007 | CBC, CTR, CFB, OFB without authentication | Data can be changed without detection; see the [bit-flip demo](demos.md) |
| QK008 | Insecure random numbers | Predictable values must not be used for keys, IVs or tokens |
| QK009 | DES, 3DES, RC4 | Broken or too weak for modern use |
| QK010 | Quantum-vulnerable public-key crypto | Informational, shown by `inventory` only |

## Notes on coverage

- In shell scripts, plain `-aes-256-cbc` is not reported by QK007, because
  `openssl enc` has no authenticated mode to switch to. CTR, CFB and OFB are.
- If the same file computes a MAC, QK007 stays silent for that file.
- QK002 and QK003 read shell scripts only, not Python or C.
- `sudo`, `doas`, `env`, `nohup`, `time`, `nice` and `exec` in front of a
  command are skipped, so `sudo openssl enc ...` is recognised.
- A command named through a variable is recognised when the variable name starts with `openssl` (for example `$OPENSSL`, `"${OPENSSL}"` or `${OPENSSL:-openssl}`). Any other variable (`$TOOL enc ...`) is not recognised, because the scanner cannot know what it holds.
- A mode referenced by name rather than called (`"mode": modes.CBC`) is not
  seen.
