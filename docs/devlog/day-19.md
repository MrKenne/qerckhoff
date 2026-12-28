# Day 19: inventory and QK010

## Built
- `qerckhoff inventory <path>` lists the cryptography a file or folder
  uses, grouped by status: quantum-vulnerable, already broken, reduced
  margin, key size not visible, no known problem.
- QK010 marks the quantum-vulnerable public-key algorithms (RSA, DSA, DH,
  EC, Ed25519, X25519). It exists only in the inventory.
- `--format json` and `-o FILE` work like in `scan`. The `exclude` setting
  of `.qerckhoff.toml` applies; `--config` and `--no-config` too.
- Detection for shell (`openssl genrsa`, `genpkey -algorithm`, `-newkey`,
  `ssh-keygen -t`, cipher and hash options, `md5sum`), Python
  (`cryptography`, PyCryptodome, `hashlib`) and C (`RSA_*`, `EC_KEY_*`,
  `EVP_*` ciphers and hashes, name strings).
- `catalog.py` holds the classification, so the report and later features
  share one table.

## Learned
- `scan` exits 1 on any finding by default, so an informational rule would
  fail every build that uses RSA. Keeping QK010 out of `scan` avoids that.
- AES-128 is a judgement call. Grover halves the key length in theory, but
  AES-128 is still widely accepted; AES-256 is the conservative choice.
- Sharing one normaliser per kind (public key, cipher, hash) keeps the
  three languages consistent.

## Stuck on
- Nothing blocking.

## Next
- Day 20: CBOM-style export of the inventory.

## Limits
- Only key generation and use are detected. Loading a key from a file
  (`load_pem_private_key`) is not, so the key type stays unknown.
- Key sizes are not read (RSA-1024 and RSA-4096 look the same).
- `explain QK010` and a SARIF rule do not exist yet.
- Inline `qerckhoff: ignore` comments do not apply to the inventory.
- SHA-224 is not recognised.
