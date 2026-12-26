# Day 15: QK007 and QK008

## Built
- QK007 (encryption without authentication, medium). Shell: `-ctr`, `-cfb`
  and `-ofb` in `openssl enc`, unless the same file computes a MAC. Python:
  the `cryptography` modes CBC, CTR, CFB, CFB8 and OFB, unless the file also
  uses an AEAD cipher, GCM or HMAC.
- QK008 (insecure random numbers, high). Shell `$RANDOM` and Python
  `random.*` calls, only on a line that also names a key, iv, salt, nonce,
  token, secret or password.
- A new `Rule.check_source(path, text)` hook for rules that need the raw
  text. The default does nothing, so the other rules are unchanged.
- Python corpus: QK007 and QK008 pairs (4 pairs in total now).
- The `explain` notes for both rules now say what is and is not reported.

## Learned
- The shell parser turns `$((RANDOM % 256))` into pieces and `RANDOM` shows up
  as a program name. A rule that needs the original text must read it.
- A rule should not flag what the user cannot fix. `openssl enc` has no
  authenticated mode, so flagging plain CBC there would only add noise.
- Matching a word with letter checks on both sides stops "iv" from matching
  inside "private".

## Stuck on
- Deciding about CBC. Reporting it would break every "fixed" twin of the
  corpus, and in shell there is nothing better to switch to.
- The QK007 fixed sample used CBC, so it was clean even without the MAC. It
  now uses CTR, so it is clean only because of the MAC.

## Next
Day 16: SARIF output (`--format sarif`) for GitHub code scanning.

## Limits
- QK007 does not report plain CBC in shell, and does not read Pycryptodome's
  `AES.MODE_CBC` (the front-end cannot read non-literal arguments).
- A MAC anywhere in the file clears QK007 for the whole file. It does not
  check that the MAC covers the right data.
- QK008 needs the secret-looking name on the same line as the random call. In
  Python a call that continues over several lines is checked on its first
  line only. A function called `make_key` does not count by itself.
- `random.SystemRandom` and `secrets` are never reported.
