# Shell corpus

Small shell scripts used to test Qerckhoff's rules. Each rule is tested
against a vulnerable script (it must be flagged) and a fixed twin (it must not).

## Layout

- `vulnerable/` holds scripts that each contain one cryptographic mistake.
- `fixed/` holds the same script with that one mistake corrected.
- A pair shares a file name. The name starts with the rule id, and the line
  `# qerckhoff-target: QKxxx` repeats it so tools can read it.

## Samples

| File | Rule | Mistake | What the fixed twin does |
|------|------|---------|--------------------------|
| `qk001_ecb.sh` | QK001 | ECB mode | uses CBC |
| `qk002_static_iv.sh` | QK002 | all-zero IV | random IV per encryption |
| `qk003_hardcoded_key.sh` | QK003 | key written in the script | key from the environment |
| `qk004_no_salt.sh` | QK004 | `-nosalt` | random salt |
| `qk005_no_pbkdf2.sh` | QK005 | no `-pbkdf2` | `-pbkdf2 -iter 600000` |
| `qk006_weak_hash.sh` | QK006 | MD5 and SHA-1 | SHA-256 |
| `qk007_unauth_mode.sh` | QK007 | CTR with no integrity check | encrypt-then-MAC |
| `qk008_insecure_rng.sh` | QK008 | key from `$RANDOM` | `openssl rand` |
| `qk009_legacy_cipher.sh` | QK009 | 3DES | AES-256 |

QK010 (quantum-vulnerable public-key cryptography) has no shell sample yet;
it arrives with the inventory work.

## Rules of the corpus

- Dummy data only. No real keys, passwords or personal data. Passwords and keys
  come from environment variables or are obvious patterns.
- The scripts are read by Qerckhoff and never executed by the tests.
- A fixed twin is clean for its **target rule only**. Several fixed twins use
  CBC mode, which QK007 would flag, because `openssl enc` cannot do
  authenticated encryption. How QK007 treats these is decided on Day 15.
- Comments in some fixed twins deliberately mention the old mistake (for
  example the word "ECB"). A rule must look at commands, not at words.

## Adding a sample

1. Create the file in both folders with the same name, starting with the rule id.
2. Copy the two header lines, and set the same `qerckhoff-target` in both.
3. Add a row to the table above.
4. Run `pytest`. `tests/test_corpus.py` checks the structure.