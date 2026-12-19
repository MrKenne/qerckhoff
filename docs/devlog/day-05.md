# Day 5: The shell corpus

## Built
- 9 pairs of shell scripts (QK001 to QK009): a vulnerable script and a fixed twin.
- `corpus/README.md` describing the layout and the rules of the corpus.
- `tests/test_corpus.py`: checks that every vulnerable script has a twin,
  that the twins share a target rule, and that every file has an
  educational header.
- `.gitattributes` so `.sh` files keep Unix line endings.
- 57 tests, all passing.

## Learned
- A good test pair changes exactly one thing, so a rule that fires on both
  files is clearly wrong.
- `pytest.mark.parametrize` turns one test into one test per file, and a
  failure names the file.
- Some fixed twins still use CBC, which QK007 will flag. I will decide how
  to handle that on Day 15.
- Comments in the fixed twins mention "ECB" on purpose. Rules must read
  commands, not words.

## Stuck on
- One file (`corpus/fixed/qk001_ecb.sh`) stayed at 0 bytes after pasting,
  probably because the paste went into the wrong tab or was not saved. I
  wrote it from the terminal instead and checked the size with
  `Get-Item ... | Select-Object Length`.

## Next
Day 6: a shell front-end that turns a script into commands with line numbers.