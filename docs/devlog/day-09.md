# Day 9: QK002 and QK003

## Built
- QK002 (high): a literal value after `-iv` means a static IV.
- QK003 (critical): a key or password written into an `openssl` command:
  `-K`, `-k`, `-pass`/`-passin`/`-passout` with `pass:`, and `-macopt`
  with `key:` or `hexkey:`.
- `rules/common.py` with `is_literal`: a word is literal when it has no
  `$` and no backtick.
- `tests/test_corpus_rules.py`: every implemented rule must flag its
  vulnerable sample and leave its fixed twin alone.
- 235 tests in total, all passing.

## Learned
- "Is this value fixed?" is a useful question for several rules, so it
  became a shared helper.
- The same corpus file can trip more than one rule. After adding rules, the
  earlier "folder scan finds 1 finding" test had to change to 3.
- Near-miss tests (variables, comments, other programs, a dangling `-iv`)
  matter as much as the cases that should be flagged.

## Stuck on
- Nothing serious today.

## Limits
- A literal stored in a variable first (`IV=0000...` then `-iv "$IV"`) is not
  caught, because the parser skips assignments.
- `-K` and `-k` are checked in every `openssl` command, not only `enc`.
- A single-quoted `'pass:$PW'` contains a `$`, so it is treated as not
  literal and is not flagged.

## Next
Day 10: QK004 (`-nosalt`) and QK005 (`enc` without `-pbkdf2`).