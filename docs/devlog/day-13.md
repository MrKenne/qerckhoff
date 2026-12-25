# Day 13: JSON output

## Built
- `reporters/json_report.py`: `format_json(findings, files_scanned)` gives
  a stable report with `schema_version`, `tool`, `summary` and `findings`.
  Findings are sorted by path, line and rule, and the summary counts each
  severity (highest first).
- `qerckhoff scan <path> --format json` prints it.
- `qerckhoff scan <path> -o FILE` writes the report to a file. Missing
  folders are created, the file is UTF-8 with LF line endings, and the
  screen only shows "Report written to FILE".
- Exit codes are unchanged, so `--fail-on` works with both formats.

## Learned
- The same data can be shown in several formats. The scanner finds, a
  reporter only formats, and `run_scan` picks the reporter. SARIF on
  Day 16 is one more function of the same shape.
- Output to a pipe or a file is part of the interface. Windows PowerShell
  5.1 writes `>` redirection as UTF-16, which many tools cannot read, so
  `-o` always writes plain UTF-8.
- Keep a schema version in machine-readable output, so that later changes
  can be told apart from the old format.
- Errors go to stderr and the report to stdout, so a pipeline can parse
  stdout without error messages mixed in.

## Stuck on
- What `-o` should print. I settled on one confirmation line, so the
  command is not silent when a person runs it.

## Limits
- A missing path gives no report at all, not an empty JSON document.
- Findings that cannot be read (`OSError`) are listed on stderr only, not
  in the JSON.
- The text report for an empty folder still says "No shell scripts found."
- There is no `--format sarif` yet (Day 16).

## Next
Day 14: the `explain` command and the `lab/` demos, then tag v0.2.0.
