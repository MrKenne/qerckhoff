# Day 7: First rule, text reporter, scan command

## Built
- `Rule.check` now receives parsed shell commands instead of raw text.
- QK001 (ECB mode): handles `-aes-128-ecb`, `-cipher aes-128-ecb` and the
  old `openssl aes-128-ecb` shorthand. Comments and file names such as
  `picture-ecb` are not flagged.
- Text reporter: `path:line: QK001 [high] message`, sorted, with a count.
- `scanner.py`: runs every registered rule over a script.
- `commands.py`: `run_scan` returns the report text and an exit code
  (0 clean, 1 findings, 2 error).
- `qerckhoff scan FILE`, with `--version` and the no-argument help kept.
- 136 tests in total, all passing.

## Learned
- Keeping the logic in `run_scan` and only argument parsing in `cli.py`
  made the command easy to test without a terminal.
- Errors go to stderr and reports to stdout, so output can be redirected
  safely.
- A decorator can register a class when its module is imported, so a new
  rule only needs a new file and one import line.
- Testing each rule against its vulnerable file, its fixed twin and
  near-misses catches both missed problems and false alarms.

## Stuck on
- `pytest` failed with `No module named 'qerckhoff.commands'` because I
  had skipped the step that created `commands.py`. The clue was
  "collected 125 items / 1 error": the count was lower than expected.
  Creating the file and committing in the right order fixed it.

## Limits at the end of Week 1
- `scan` takes one file, not a directory (Day 8).
- Only QK001 exists. The other eight corpus pairs are not checked yet.
- Only shell scripts are understood.

## Next
Day 8: scan directories, skip `.git` and `.venv`, and add `--fail-on`.