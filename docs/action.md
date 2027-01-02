# GitHub Action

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
| `config` | empty | Path to a `.qerckhoff.toml` (empty means auto-detect) |
| `no-config` | `false` | Ignore any config file |
| `python-version` | `3.12` | Python used to run the scan |
| `sarif-file` | `qerckhoff.sarif` | Where the SARIF report is written |
| `upload-sarif` | `true` | Upload the SARIF to code scanning |

Output: `exit-code` (0 clean, 1 findings at or above `fail-on`, 2 error).

## How it works

1. It sets up Python and installs Qerckhoff from the action's own checkout.
2. It runs the scan and records the exit code instead of failing at once.
3. It uploads the SARIF file, which happens even when the scan found problems.
4. It fails the job, if needed, using the recorded exit code.

Inputs reach the shell only through environment variables, never pasted into
the script text, so a crafted input cannot become shell code.

## Notes

- Uploading needs a public repository or GitHub Advanced Security. Otherwise
  set `upload-sarif: "false"`.
- Pull requests from forks get a read-only token, so the upload step is allowed
  to fail without failing the job.
- Pin to a release tag (for example `@v1.0.0`) once it exists.
