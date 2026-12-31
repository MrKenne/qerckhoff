# Day 24: GitHub Action

## Built
- `action.yml`: a composite action that installs Qerckhoff from its own
  checkout, scans a path, writes SARIF, uploads it to code scanning and then
  fails the job if the scan said so.
- `.github/workflows/action-test.yml`: runs the action on this repo (must be
  clean) and on `corpus/vulnerable` (must exit 1), then checks the SARIF files.
- `tests/test_action.py`: checks the metadata and runs the same commands the
  action runs.

## Learned
- A failing step skips later steps, so the scan step records its exit code in
  `$GITHUB_OUTPUT` and exits 0. The last step applies the code, after the upload.
- Passing inputs through `env:` instead of pasting them into `run:` stops a
  crafted input from becoming shell code (script injection).
- `python -m qerckhoff` avoids depending on `PATH` or the script name.

## Stuck on
- Nothing blocking yet. The real test is the first Actions run.

## Limits
- The upload needs a public repo or GitHub Advanced Security.
- Each run installs Qerckhoff from source (a few seconds, no caching).
- The log shows a text report. The SARIF is only visible in code scanning.

## Next
- Day 25: dogfooding, i.e. run Qerckhoff on real open-source code.
