# Inventory and readiness

## inventory

Lists where a codebase generates or uses cryptography, and classifies each use
by how it holds up against a quantum computer.

```powershell
qerckhoff inventory src
qerckhoff inventory src --format json
qerckhoff inventory src --format cbom -o cbom.json
```

Statuses:

| Status | Meaning |
| --- | --- |
| `quantum-vulnerable` | Public-key crypto broken by Shor's algorithm (RSA, ECDSA, DH, ...) |
| `already-broken` | Broken today regardless of quantum computers (MD5, DES, RC4, ...) |
| `reduced-margin` | Symmetric or hash with a smaller margin under Grover's algorithm |
| `check-key-size` | Fine or not depending on the key size, which Qerckhoff does not read |
| `ok` | No known quantum concern |

The `cbom` format is a CycloneDX 1.6-shaped Cryptography Bill of Materials. It
is deterministic but has not been validated against the official schema.

## report

Turns the inventory into a verdict.

```powershell
qerckhoff report src
qerckhoff report src --format markdown -o readiness.md
qerckhoff report src --fail-under 80
```

The verdict is one of `ready`, `needs-review`, `not-ready` or
`no-cryptography`. The percentage is the share of uses that are `ok`, out of
all uses. It counts uses, not risk, so a hundred harmless uses can outweigh one
serious one. `--fail-under PERCENT` gives exit code 1 below that percentage.
Suggested actions are ordered: already-broken, then quantum-vulnerable, then
reduced-margin, then check-key-size.

## Limits

- Only key generation and use are detected, with no key sizes.
- Inline suppressions do not apply to `inventory`.
