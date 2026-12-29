# Day 21: quantum readiness report and release 0.3.0

## Built
- `readiness.py`: turns the inventory JSON into a verdict, counts per status,
  an ordered action plan and notes. Pure dict in, dict out.
- `qerckhoff report <path>` with `--format text|markdown|json`, `-o`,
  `--config`, `--no-config` and `--fail-under PERCENT`.
- Replacement advice per algorithm: ML-KEM (FIPS 203), ML-DSA (FIPS 204),
  SLH-DSA (FIPS 205), AES-256, SHA-256.
- Version bump to 0.3.0 and release notes.

## Learned
- A verdict needs a rule that fits in one sentence. The worst status wins.
- A percentage is easy to over-read, so the report says what it counts.
- Putting the logic in a pure function and the printing in a thin command
  made most of the tests plain dict checks.

## Stuck on
- The tool version in the JSON output showed 0.0.1. The version lives in
  `pyproject.toml` and `__init__.py`, and an editable install keeps its own
  copy of the metadata until it is reinstalled.

## Limits
- The percentage counts uses, not risk.
- No key sizes, certificates or running services (TLS comes in week 4).
- The report command prints its own output instead of sharing the `scan`
  output helper; the two can be merged during hardening.

## Next
- Day 22: TLS basics (`qerckhoff tls HOST`).
