# Day 20: CBOM-style export

## Built
- `cbom.py`: converts the inventory JSON into a CBOM-style document with
  the shape of a CycloneDX 1.6 CBOM (one `cryptographic-asset` per algorithm).
- `qerckhoff inventory --format cbom` (works with `-o`, `--config`, `--no-config`).
- A table mapping every catalog algorithm to a CycloneDX primitive (`pke`,
  `signature`, `key-agree`, `hash`, `block-cipher`, `stream-cipher`).
- NIST quantum security levels: 0 for quantum-vulnerable and already-broken
  algorithms, 1/3/5 for AES-128/192/256.
- A test that fails if a new catalog algorithm has no primitive mapping.

## Learned
- A bill of materials is mostly a naming and structure problem. The same
  facts as `inventory`, in a shape other tools can read.
- Reproducible output matters: no timestamp and no random serial, so the
  same input gives the same file and diffs stay small.
- A thin wrapper around an existing function is a smaller change than
  editing every place that calls it.

## Stuck on
- Not having the CycloneDX schema at hand. The field names are from memory,
  so the export is called CBOM-style and not "valid CycloneDX".

## Limits
- Not validated against the official schema.
- No key sizes, so no classical security level.
- No certificates, protocols or related key material yet.
- SHA-2, SHA-3 and ChaCha20 have no quantum level assigned.

## Next
- Day 21: `qerckhoff report` (Quantum Readiness Report), then bump to 0.3.0
  and tag.
