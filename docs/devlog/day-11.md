# Day 11: QK006 and QK009

## Built
- QK006 (medium): MD4, MD5 and SHA-1 in openssl commands (`dgst -md5`,
  `openssl sha1 file`, `-md sha1`, `-digest sha1`, `req -sha1`) and the
  `md5sum` / `sha1sum` programs.
- QK009 (high): DES, 3DES, RC4 and RC2 in openssl commands (`enc -des3`,
  `genrsa -des3`, `openssl des-ede3-cbc`, `-cipher X`, TLS cipher lists
  given with `-cipher` / `-ciphers`).
- Each message names the exact algorithm that was found.

## Learned
- A hash is collision resistant if nobody can find two inputs with the same
  digest. MD5 lost that in 2004 and SHA-1 in 2017, so signatures and
  certificates must not rely on them.
- DES has a 56-bit key, so it can be brute-forced. 3DES has 64-bit blocks,
  which enables the Sweet32 attack on large amounts of data. RC4 has a
  biased keystream and is banned in TLS.
- Adding a rule can break old tests that were only "clean" by accident.
  A new rule turned a `-des-ecb` test command into an extra finding, and
  the corpus hygiene test is there to catch the same thing in the samples.

## Stuck on
- Deciding the severity of QK006. MD5 as a plain file checksum is not
  an attack, so I chose medium, below the high of broken ciphers.

## Limits
- `md5sum` and `sha1sum` are flagged even when used only as checksums.
- HMAC-SHA1 is flagged too, although HMAC is far less affected.
- Only option names, the subcommand, `-md`, `-digest`, `-cipher` and
  `-ciphers` are read. `pkcs12 -descert`, `-keypbe PBE-SHA1-3DES` and
  values from variables are not seen.
- Python `hashlib.md5` and C `EVP_md5` need the other front-ends (Day 12
  and Day 17).

## Next
Day 12: the Python `ast` front-end, so rules can read Python code too.
