# Day 18: configuration and suppressions

## Built
- `.qerckhoff.toml` in the scanned folder with `exclude`, `disable` and
  `per-file-ignores`. Mistakes in the file stop the scan with exit code 2.
- `--config FILE` and `--no-config` on `scan`. A note on stderr says which
  settings file was used.
- Inline suppressions: `# qerckhoff: ignore` or `# qerckhoff: ignore QK001, QK006`,
  with `//` in C. They work on the same line or on a comment line right above.
- This repository's own `.qerckhoff.toml` skips `lab/`, `corpus/` and `tests/`,
  so `qerckhoff scan .` no longer reports the deliberately insecure samples.
- Python 3.11 is now the minimum, because `tomllib` is built in from 3.11.

## Learned
- Looking for the config file in parent folders would make
  `scan corpus\vulnerable` pick up the repository config and hide every
  finding. Reading it only from the scanned folder avoids that.
- A suppression typo must never hide more than intended, so
  `ignore QK1` suppresses nothing.
- Exclude patterns are matched against paths relative to the scanned folder,
  so the name of the folder itself never matters.
- My first config tests read `files_scanned` from the wrong place in the JSON
  report. Read the real output before writing a test against it.

## Stuck on
- Nothing blocking.

## Next
- Day 19: inventory and QK010 (quantum-vulnerable public-key crypto).

## Limits
- No search for the config in parent folders.
- A marker inside a string literal still counts as a suppression.
- `fail_on` is not a config setting yet.
- Rule ids in the config are checked for their format, not against the rules
  that exist.
