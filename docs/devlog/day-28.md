# Day 28: Hardening

## Built

- The scanner now recognises a command named through an OpenSSL variable: `$OPENSSL`, `"$OPENSSL"`, `${OPENSSL}`, `$OPENSSL_BIN`, `${OPENSSL:-openssl}`, also after `sudo` or `VAR=1`. `ShellCommand.is_openssl` asks one helper, so every rule benefits.
- A `.py` file that does not parse now gives `warning: <path>: not scanned, invalid Python: <reason> (line N)` on stderr. Before, it gave "No findings." with exit 0.
- `tests/test_hardening.py` and `tests/test_parse_warning.py`.
- The docs build runs with `mkdocs build --strict`, so a broken link fails CI.

## Learned

- The Day 25 dogfood run called testssl.sh "blind" and I left it at that. A blind spot you can name is a blind spot you can fix.
- A silent skip is the worst kind of failure for a scanner: the output looks the same as a clean result. Only the warning tells them apart.
- I kept the exit code tied to findings. If a warning changed it, one unparseable test file would turn every CI run red.

## Result on testssl.sh

After the fix the scan reads 19 files and reports 12 findings (QK002 x6, QK003 x6). These are not all triaged as true positives. The triage is in `docs/dogfooding-results.md`. The other three projects did not change.

## Stuck on

- Deciding what a variable name must look like. `$TOOL` could hold openssl, but treating every variable as openssl would flag `echo $OPENSSL enc` style text and unrelated commands. Rule: the name has to start with `openssl`.

## Next

- Day 29: packaging and polish.

## Limits

- Only variables starting with `openssl` are recognised. A variable with another name is not.
- The warning covers Python only. The shell and C parsers do not report lines they skip.
- `inventory` does not print the parse warning yet.
