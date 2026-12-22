# Day 10: QK004 and QK005

## Built
- QK004 (medium): `-nosalt` on an openssl command.
- QK005 (medium): `openssl enc` (or the `openssl aes-256-cbc` shorthand)
  that derives its key from a password without `-pbkdf2` or `-iter`.
- `tests/test_corpus_hygiene.py`: every vulnerable sample may only trigger
  its own rule, every fixed sample must be clean.

## Learned
- `enc` turns a password into a key with a KDF. The old default is a single
  hash round, so guessing is cheap. PBKDF2 repeats the hash many times;
  `-iter` sets how many, and in OpenSSL it also switches PBKDF2 on.
- A salt is random data mixed into the password. Without it the same
  password gives the same key and IV for every file, which allows
  precomputed attacks and makes equal plaintexts encrypt identically.
- A raw key (`-K`) skips the KDF, so QK005 does not apply to it.
- `enc -base64` and `genrsa -aes256` contain cipher-like words but are not
  password-based `enc` encryption. The rule has to tell them apart.

## Stuck on
- Deciding what counts as "uses a cipher". I match option names against a
  list of cipher families. This is a heuristic.
- My pasted code landed in root files while the real files stayed empty.
  Writing files from the terminal with here-strings fixed it.

## Limits
- A fixed salt given with `-S` is not flagged.
- Decrypting legacy files without `-pbkdf2` is flagged too, because the
  command looks the same as encrypting.
- Cipher detection is by name prefix, so an unusual cipher name is missed.
- Options built from variables (`$OPTS`) are not seen.

## Next
Day 11: QK006 (MD5/SHA-1) and QK009 (DES/3DES/RC4).
