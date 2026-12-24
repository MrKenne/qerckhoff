# Day 12: the Python front-end

## Built
- `frontends/python.py`: `parse_python(text)` walks the standard `ast` tree
  and returns every named call as a `PyCall` (line, source line, dotted
  name, constant arguments).
- Import aliases are resolved, so `from hashlib import md5 as m` then
  `m()` is reported as `hashlib.md5`.
- `Rule.check_python()` is optional and finds nothing by default. The
  scanner uses it for `.py` files and `check()` for everything else.
- Folder scans now include `.py` files.
- QK006 reads `hashlib.md5`, `hashlib.sha1`, `hashlib.new("md5")`,
  `hashlib.pbkdf2_hmac("sha1", ...)`, PyCryptodome hashes and
  `cryptography` hashes.
- QK009 reads `Crypto.Cipher.DES/DES3/ARC4/ARC2` and the `cryptography`
  `TripleDES` and `ARC4` algorithms.
- Python samples in `corpus/python/{vulnerable,fixed}`, kept apart from
  the shell corpus.

## Learned
- Reading code as a tree beats matching text. Strings and comments that
  contain `hashlib.md5` are never calls, so they cannot give false alarms.
- Rules need the full name of a call. Without resolving imports a rule
  could not tell `hashlib.md5` from `md5` or from an alias.
- A parser has to cope with broken input. Source that does not parse
  gives no findings instead of a crash.

## Stuck on
- Where the Python hook belongs. A separate rule class per language would
  split one idea (weak hashes) over two files, so each rule gets an
  optional `check_python` next to its shell `check`.

## Limits
- Names are resolved without scopes: a local variable called like an
  import confuses it.
- A call needs an import to be recognised. `DES.new()` after
  `from Crypto.Cipher import *` is missed.
- Only literal arguments are read. `hashlib.new(name)` is not flagged.
- `hashlib.md5(data, usedforsecurity=False)` is still flagged.
- Files that fail to parse are skipped silently. Reporting them comes
  with the reporters in Week 3.
- `commands.py` still says "No shell scripts found." for an empty folder.

## Next
Day 13: the JSON reporter with `--format json` and `-o`.
