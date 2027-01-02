# Qerckhoff

[![CI](https://github.com/MrKenne/qerckhoff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MrKenne/qerckhoff/actions/workflows/ci.yml)

> Inspect the crypto. Understand the risk. Prepare for what's next.

Qerckhoff is an educational cryptography scanner and learning lab,
inspired by hands-on OpenSSL experiments with encryption modes,
keys, IVs, and padding.

## Planned capabilities

- Identify selected cryptographic misuse patterns in source code.
- Explain findings through reproducible educational demonstrations.
- Produce reports for developers and CI pipelines.
- Build a best-effort inventory for post-quantum migration review.

## Status

- Day 1: Project setup. The scanner has not yet been implemented.
- Day 2: Package skeleton ready. `qerckhoff --version` works. The scanner is not implemented yet.
- Day 3: Continuous integration is in place. Tests run automatically on every push.`qerckhoff--version` works. The scanner is not implemented yet.
- Day 4: Core data model (Severity, Finding, Rule, rule registry) and ruff linting in CI
- Day 5: shell corpus (9 vulnerable/fixed pairs, QK001-QK009) and corpus tests
- Day 6: shell front-end (parses scripts into commands with line numbers)
- Day 7: first rule (QK001, ECB mode), text reporter and `qerckhoff scan FILE`
- Day 8: `scan` accepts folders, `--fail-on`, exit codes 0/1/2
- Day 9: rules QK002 (static IV) and QK003 (hardcoded key or password)
- Day 10: rules QK004 (no salt) and QK005 (`enc` without `-pbkdf2`)
- Day 11: rules QK006 (MD5/SHA-1) and QK009 (DES/3DES/RC4)
- Day 12: Python front-end (`ast`); QK006 and QK009 now read Python code too
- Day 13: JSON output (`--format json`) and report files (`-o FILE`)
- Day 14: `qerckhoff explain` describes a rule in plain language
- Day 15: rules QK007 (unauthenticated modes) and QK008 (insecure random numbers)
- Day 16: `--format sarif` for GitHub code scanning'
- Day 17: lightweight C front-end (QK001, QK006, QK007, QK008 and QK009 read `.c` and `.h` files)
- Day 18: `.qerckhoff.toml` settings and inline `qerckhoff: ignore` suppressions
- Day 19: `qerckhoff inventory` lists the cryptography in use and marks quantum-vulnerable algorithms (QK010)
- Day 20: `qerckhoff inventory --format cbom` exports a CBOM-style (CycloneDX 1.6 shape) bill of materials
- Day 21: `qerckhoff report` prints a Quantum Readiness Report with a verdict and an action plan (release 0.3.0)
- Day 22: `qerckhoff tls HOST` checks the protocol versions, cipher and certificate of a server
- Day 23: `qerckhoff tls` probes post-quantum key exchange groups (X25519MLKEM768 and others) and reports TLS006
- Day 24: GitHub Action (composite, SARIF upload, self-test workflow)
- Day 25: dogfooding on real projects (BOM, sudo wrappers, digest_size fixes)
- Day 26: bit-flip demo (why QK007 matters)
- Day 27: MkDocs documentation site with a docs workflow
- Day 28: hardening. Recognises `$OPENSSL` style commands and warns about Python files that cannot be parsed.

## Safety

Qerckhoff is an educational project, not an audited security tool.
It cannot guarantee that code is secure or post-quantum ready.
See [ETHICS.md](ETHICS.md).

Follow the build in [the development log](docs/devlog/).

## JSON output

Machine-readable output for CI and other tools:

    qerckhoff scan corpus\vulnerable --format json
    qerckhoff scan corpus\vulnerable --format json -o report.json

The JSON has `schema_version`, `tool`, `summary` and `findings`. The exit
code works as before, so `--fail-on high` still gates a pipeline.

## Inventory

`qerckhoff inventory` lists the cryptography a codebase uses instead of
judging it. It reads shell, Python and C files, like `scan`.

    qerckhoff inventory src
    qerckhoff inventory . --format json -o inventory.json

Every algorithm gets a status:

- **Quantum-vulnerable (QK010):** RSA, DSA, DH, elliptic curves, Ed25519,
  X25519. Shor's algorithm breaks them on a large quantum computer.
- **Already broken:** MD5, SHA-1, DES, 3DES, RC4, RC2.
- **Reduced margin:** AES-128 (Grover's algorithm halves the key length).
- **Key size not visible:** a bare `AES` call in Python or C.
- **No known problem:** AES-192/256, ChaCha20, SHA-2, SHA-3.

QK010 is informational, so it appears only in the inventory. `scan` does not
report it, because RSA is fine to use today and should not fail a build.
The `exclude` setting of `.qerckhoff.toml` applies to the inventory too.

## CBOM export

`qerckhoff inventory <path> --format cbom` writes the inventory as a
CBOM-style JSON document (Cryptography Bill of Materials). It has the shape
of a CycloneDX 1.6 CBOM: one `cryptographic-asset` component per algorithm,
the file and line of every use as `evidence.occurrences`, and
`qerckhoff:status`, `qerckhoff:uses` and `qerckhoff:rule-id` properties.

```
qerckhoff inventory corpus\vulnerable --format cbom -o cbom.json
```

Public-key and already-broken algorithms get `nistQuantumSecurityLevel` 0.
AES-128, AES-192 and AES-256 get levels 1, 3 and 5.

Limits: the file is CBOM-style and has not been validated against the
official CycloneDX schema. Key sizes are not read, so there is no classical
security level. Certificates and protocols are not covered yet. There is no
timestamp or serial number, so the same input always gives the same file.

## Quantum readiness report

`qerckhoff report <path>` turns the inventory into a Quantum Readiness
Report: a verdict, the number of uses per status, and an action plan that
puts the most urgent algorithms first and names a replacement (for example
ML-KEM and ML-DSA for public-key crypto, AES-256 for weak symmetric ciphers).

```
qerckhoff report corpus\vulnerable
qerckhoff report . --format markdown -o readiness.md
qerckhoff report . --fail-under 80
```

Formats: `text` (default), `markdown` and `json`. `--fail-under PERCENT`
exits 1 when fewer than PERCENT of the cryptographic uses are rated ok, so
it can gate a CI job. It is ignored when no cryptography is found.

Verdicts: Not ready (something is already broken or quantum-vulnerable),
Needs review (reduced margin or unknown key size), Ready, and No
cryptography found.

Limits: the percentage is a count of uses, not a risk score. The report only
knows what `inventory` can see in source files: no key sizes, certificates or
running services. The replacement advice follows the NIST post-quantum
standards as I know them and should be checked against the current documents.

## TLS check

`qerckhoff tls HOST` connects to a server, completes the TLS handshake and
reports what it negotiated: protocol version, cipher, certificate details,
and which TLS versions the server accepts. It sends no application data.

```
qerckhoff tls example.com
qerckhoff tls example.com:8443 --format json -o tls.json
qerckhoff tls example.com --fail-on high --timeout 10
```

`HOST` can be a name, `host:port` or an `https://` URL. Checks (not part of
`scan`, so they are not in `explain` or SARIF):

- TLS001 (high): certificate not trusted, with the reason
- TLS002 (medium, or high if expired): certificate expires within 30 days
- TLS003 (high): TLS 1.0 or 1.1 accepted (deprecated by RFC 8996)
- TLS004 (low): TLS 1.3 not supported
- TLS005 (high): weak negotiated cipher

Exit codes: 0 clean, 1 a finding at or above `--fail-on` (default `info`),
2 the server could not be reached or the target is not valid.

Only test servers you own or that are meant for testing.

Limits: for an untrusted certificate Python gives no subject or expiry date.
A protocol shown as "not tested" means this machine's OpenSSL could not try
it, not that the server refuses it. Post-quantum key exchange is probed (see below). No revocation, chain or key-size checks.

## Post-quantum key exchange

`qerckhoff tls HOST` also asks the server which key exchange groups it
accepts. For each group it sends a minimal TLS 1.3 ClientHello that offers
only that group and no key share. A server that supports the group replies
with a HelloRetryRequest naming it, and a server that does not sends an
alert. The probe reads that first reply and closes the connection. No key
exchange is completed and no data is sent.

Groups probed: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, the
older draft name X25519Kyber768Draft00, and classical X25519 as a control.
Each is reported as supported, not supported or unknown.

```
qerckhoff tls example.com
qerckhoff tls example.com --fail-on low
```

TLS006 (info): reported when every post-quantum group was tried and
refused. Because `--fail-on` defaults to `info`, such a server makes the
command exit 1. Use `--fail-on low` to ignore it. An unknown answer never
produces a finding.

Limits: group ids and message layouts were written from memory of RFC 8446
and the hybrid key exchange drafts. Only the first reply record is read, so
a server that splits its reply gives unknown. The server's own preference
order is not measured, only support. A draft group is not a sign of a
current deployment.

## GitHub Action

Run Qerckhoff on every push and pull request, and send the results to the
repository's **Security > Code scanning** tab.

```yaml
name: crypto-scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # needed to upload SARIF

jobs:
  qerckhoff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: MrKenne/qerckhoff@main
        with:
          path: .
          fail-on: high
```

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | File or folder to scan |
| `fail-on` | `high` | Lowest severity that fails the job |
| `config` | empty | Path to a `.qerckhoff.toml` (empty = auto-detect) |
| `no-config` | `false` | Ignore any config file |
| `python-version` | `3.12` | Python used to run the scan |
| `sarif-file` | `qerckhoff.sarif` | Where the SARIF report is written |
| `upload-sarif` | `true` | Upload the SARIF to code scanning |

Output: `exit-code` (0 clean, 1 findings at or above `fail-on`, 2 error).

Notes:

- The SARIF is uploaded even when the scan fails, and the job fails afterwards.
- Code scanning upload needs a public repository or GitHub Advanced Security.
  On a private repository without it, set `upload-sarif: "false"`; the log
  report and the exit code still work.
- Pull requests from forks get a read-only token, so the upload step is allowed
  to fail without failing the job.
- After the v1.0.0 release, pin to the tag (`@v1.0.0`) instead of `@main`.
- This repository tests its own action in `.github/workflows/action-test.yml`.

## Dogfooding

Qerckhoff was run on four real open-source projects (shallow clones, scanned
with `--no-config`) to look for crashes and false positives. The harness is
`scripts/dogfood.py`; the latest counts are in `docs/dogfooding-results.md`.

| Project | Language | Files | Findings | Verdict |
| --- | --- | --- | --- | --- |
| itsdangerous | Python | 16 | 1 | 1 true positive (SHA-1 as the default signer hash) |
| tiny-AES-c | C | 5 | 0 | Correct: it implements AES itself and never calls OpenSSL |
| testssl.sh | shell | 19 | 12 | Readable since Day 28: it calls `$OPENSSL`, which the scanner now recognises (QK002 x6, QK003 x6). Triage in docs/dogfooding-results.md |
| paramiko | Python | 70 | 7 | 5 true positives (3 in test code), 2 false positives |

Before the fixes: 8 findings, 6 true positives (3 of them in test code) and 2
false positives. No crashes, and every project scanned in under 10 seconds.

What it found, all fixed in Day 25:

- A UTF-8 byte-order mark made a Python file unparseable, so it was skipped.
- `sudo openssl ...` was not recognised (also `doas`, `env`, `nohup`, `time`,
  `nice`, `exec`).
- `sha1().digest_size` was flagged although nothing is hashed.

Known limits this exposed:

- A command named through a variable (`$OPENSSL enc ...`) is not recognised,
  so scripts written that way are mostly invisible to the openssl rules.
- A mode referenced as a name (`"mode": modes.CBC`) is not a call, so it is
  not seen.
- Four projects is a small sample. The percentages are illustrations, not a
  benchmark.

## Bit-flip demo

QK007 flags CBC, CTR, CFB and OFB used without a MAC. The demo shows the
damage. Encryption hides data, but it does not stop someone changing it.

```powershell
python -m qerckhoff.demo_bitflip
```

It encrypts `PAY ALICE 0100 EUR`. An attacker who never sees the key flips
ciphertext bits, and the receiver decrypts `PAY ALICE 9100 EUR` without any
error. The same tampering against encrypt-then-MAC (HMAC-SHA256) is rejected
before anything is decrypted.

- The Python demo uses a toy keystream cipher so it needs no dependencies.
  CTR, CFB and OFB are also "plaintext XOR keystream", so they share the
  weakness. The toy cipher is for teaching only.
- `lab/qk007_bitflip_demo.sh` does the same with real `openssl enc
  -aes-128-ctr` (run it on Kali: `bash lab/qk007_bitflip_demo.sh`).
- In CBC the flip is less clean: changing a bit in one block garbles that
  block and flips the same bit in the next one. An attacker can still use it.
- The fix is to use an authenticated mode (AES-GCM) or to MAC the ciphertext
  and check the MAC before decrypting.

## Hardening

- Commands named through an OpenSSL variable (`$OPENSSL enc -aes-128-ecb`, `"${OPENSSL}"`, `${OPENSSL:-openssl}`) are scanned like `openssl`. The variable name must start with `openssl`.
- A Python file with a syntax error prints `warning: <path>: not scanned, invalid Python: ...` on stderr. The exit code still depends only on findings.
- testssl.sh, which uses `$OPENSSL` everywhere, now gives 12 findings (QK002 x6, QK003 x6). See `docs/dogfooding-results.md` for the triage.
## Documentation

The documentation site is built with MkDocs (Material theme) from the `docs/`
folder: usage, the rule list, inventory and readiness, the TLS check, the
GitHub Action, the demos, the dogfooding results and the devlog.

```powershell
pip install -r requirements-docs.txt
mkdocs serve
```

Then open http://127.0.0.1:8000. The `docs` workflow builds the site on every
push and pull request, and publishes it to the `gh-pages` branch when `main`
changes. To serve it, set **Settings > Pages > Source** to "Deploy from a
branch", branch `gh-pages`, folder `/ (root)`.
