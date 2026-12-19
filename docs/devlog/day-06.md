# Day 6: The shell front-end

## Built
- `parse_shell(text)`: turns a script into `ShellCommand` objects, each with
  a line number, its source text and its words.
- It skips comments, joins backslash continuations, splits on `;`, `&&`,
  `||`, `|` and `&`, drops redirections, and finds commands inside `$( ... )`.
- Helpers on `ShellCommand`: `program`, `is_openssl`, `subcommand`,
  `has_option`, `option_value`.
- 35 new tests. 92 tests in total, all passing.

## Learned
- `shlex` with `punctuation_chars=True` separates operators like `;` and `|`
  from words, which makes splitting commands simple.
- Parsing first avoids false alarms: a comment that mentions "ECB" is not
  a command that uses ECB.
- A parser should never crash on bad input. An unbalanced quote skips that
  line instead.

## Known limits (written down on purpose)
- Commands inside quotes ("$(openssl ...)") or backticks are not found.
- A here-document body is read as if it were commands.
- A lone quoted operator such as ";" is mistaken for the operator.
- A quoted string that spans several lines makes that line be skipped.
- In "2>&1" the digit 2 stays behind as a word.

## Stuck on
- Nothing serious today.

## Next
Day 7: the first rule (QK001, ECB mode), a text reporter and a minimal
`qerckhoff scan`.