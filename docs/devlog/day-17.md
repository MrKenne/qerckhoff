# Day 17: a lightweight C front-end

## Built
- `frontends/c.py`: `parse_c(text)` finds function calls in C. Comments and
  the inside of strings are blanked first, so `// MD5(x)` and `"MD5(x)"` are
  not calls. Arguments are split at top-level commas.
- C versions of QK001 (ECB), QK006 (MD4, MD5, SHA-1), QK007 (CBC, CTR, CFB,
  OFB), QK008 (`rand()` and friends) and QK009 (DES, 3DES, RC4, RC2). They
  match OpenSSL names (`EVP_aes_128_ecb`, `DES_ecb_encrypt`) and names given
  as text (`EVP_get_cipherbyname("des-ede3-cbc")`).
- `.c` and `.h` files are found by folder scans.
- `corpus/c/`: five vulnerable/fixed pairs, with their own test file.

## Learned
- Hiding comments and strings first makes a regex-based call finder
  reliable enough. The masked copy has the same length as the original, so
  offsets and line numbers still line up.
- C has a real alternative to CBC (`EVP_aes_256_gcm`), so QK007 flags CBC in C
  and in Python. In `openssl enc` it does not, because there is nothing to
  switch to.
- The C fixed samples cannot just use CBC, because QK007 would flag them.

## Stuck on
- Where the C checks go. A table in `rules/c_checks.py` leaves the existing
  rule classes untouched. A `check_c` method on each rule would be tidier;
  I may fold them together when the config work (Day 18) touches the rules.

## Next
Day 18: configuration and suppressions (`.qerckhoff.toml`, `# qerckhoff: ignore`).

## Limits
- It is not a C parser: no preprocessor, no macros, no types. A call hidden
  in a macro body is seen only where the macro is written.
- Calls through function pointers and algorithm names built at run time are
  not seen.
- QK002 and QK003 do not read C yet. `EVP_EncryptInit_ex` arguments are not
  inspected, so a literal key or IV in C is not found.
- QK008 needs a name like `key` or `iv` on the same line as `rand()`, and a
  comment on that line containing such a word can trigger it.
- C++ files (`.cc`, `.cpp`) are not scanned.
