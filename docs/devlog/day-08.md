# Day 8: Scanning folders and --fail-on

## Built
- `discovery.find_scripts`: walks a folder for `.sh` and `.bash` files in a
  stable order and skips `.git`, `.venv`, `venv`, `node_modules` and cache
  folders.
- `run_scan` accepts a file or a folder and returns a `ScanResult` (report,
  errors, exit code).
- `--fail-on LEVEL`: exit 1 only if a finding is at least that severe.
  Findings below the level are still printed.
- Exit codes: 0 clean, 1 findings at or above the level, 2 error (missing
  path, unreadable file).
- 156 tests in total, all passing.

## Learned
- Editing the folder list in `os.walk` in place (`subfolders[:] = ...`)
  prunes the walk, so big folders like `.venv` are never entered.
- Returning a small result object is clearer than a tuple once there are
  three things to return.
- Because `Severity` is an `IntEnum`, the `--fail-on` check is one
  comparison: `finding.severity >= fail_on`.
- One unreadable file should not hide the findings from all the others, so
  errors are collected and the scan continues.

## Stuck on
- Nothing serious today.

## Limits
- Only `.sh` and `.bash` files are found in a folder. A script without that
  extension must be named explicitly.
- Only QK001 exists, so most of the corpus is not checked yet.

## Next
Day 9: QK002 (static IV) and QK003 (hardcoded key).