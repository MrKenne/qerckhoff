# Day 16: SARIF output

## Built
- `qerckhoff scan <path> --format sarif` writes SARIF 2.1.0, the format
  GitHub code scanning reads.
- `reporters/sarif.py` with `build_sarif` and `format_sarif`.
- Severity mapping: critical and high are `error`, medium is `warning`,
  low and info are `note`. Each rule also carries a `security-severity`
  score (9.5, 8.0, 5.0, 3.0, 1.0), which GitHub uses to sort alerts.
- The rule list comes from the registry. Descriptions and help text come
  from the same data as `qerckhoff explain`.
- Results are sorted by path, line and rule id, so the output is stable.
- Tests for the reporter and for `--format sarif` through the CLI.

## Learned
- SARIF `level` and `security-severity` are two separate things. The level
  is the coarse category and the score is the fine ordering.
- Paths in SARIF are URIs relative to a base, so spaces must be
  percent-encoded.

## Stuck on
- Nothing blocking.

## Next
- Day 17: a lightweight C front-end.

## Limits
- Paths are relative to the current directory, so run it from the repo root.
- No `informationUri` and no fingerprints yet.
- The output has not been uploaded to GitHub code scanning yet.
