# Day 25: Dogfooding

## Built
- `scripts/dogfood.py`: clones four open-source projects (itsdangerous,
  tiny-AES-c, testssl.sh, paramiko) and runs `scan`, `inventory` and `report`
  on each. It writes a counts-only summary to `docs/dogfooding-results.md`.
- `tests/test_robustness.py`: odd files (bad encodings, NUL bytes, huge lines,
  deep nesting, unterminated constructs) must never crash any command.
- `tests/test_dogfood_fixes.py`: regression tests for the three bugs below.
- Fixes: read files with `utf-8-sig`, skip command wrappers such as `sudo`, and
  ignore `sha1().digest_size`.

## Learned
- Real code found what my own corpus never would: 8 findings across 110 files,
  2 of them false positives. Precision was 75 percent before the fixes.
- A zero can mean "clean" or "blind". testssl.sh gave 0 findings because it
  calls `$OPENSSL`, a name the shell frontend does not recognise.
- Probes that fail first (xfail) are a cheap way to collect known bugs. Once
  fixed, the marker comes off and they guard against regressions.

## Stuck on
- Nothing blocking. The `digest_size` guard is a regex on the source line, not
  a real look at how the call result is used.

## Limits
- `$OPENSSL enc ...` (program named by a variable) is not recognised.
- Modes referenced by name (`modes.CBC` in a dictionary) are not seen.
- If a line has both a size query and a real weak call, both are skipped.
- Test code counts like any other code.

## Next
- Day 26: the bit-flip demo, showing why unauthenticated modes matter.
