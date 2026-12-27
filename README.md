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
