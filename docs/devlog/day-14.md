# Day 14: explain and the lab demos

## Built
- `qerckhoff explain QK003` prints what a rule means, why it matters, a
  vulnerable and a safer example, and where to try it. Without an id it
  lists all rules. Rules that are not implemented yet show `[planned]`,
  the others show their real severity from the registry.
- `rule_docs.py` holds the explanations as plain data (QK001 to QK009).
- `lab/` has three runnable bash demos: ECB leaking patterns (QK001), a
  fixed IV (QK002) and the salt (QK004), plus a README.
- Version 0.2.0.

## Learned
- Documentation can be tested. Every vulnerable example must trigger its
  own rule and every safe example must not, so the explanations cannot
  drift away from what the scanner really does.
- A demo teaches more than a paragraph. Seeing two equal ciphertext blocks
  next to each other makes the ECB problem obvious.
- `od` squeezes repeated lines into `*` unless `-v` is given, which would
  have hidden exactly the repetition the ECB demo is supposed to show.

## Stuck on
- Where the explanation text should live. Data files need packaging
  rules, so for now it is a Python module. Later it can move to Markdown.

## Limits
- The text is English only and fixed, not generated from the rules.
- Scanning the whole repository also flags `lab/` and `corpus/`, because
  they are vulnerable on purpose. Configuration and suppressions (Day 18)
  will let the project exclude them.
- The demos are not run by the test suite, because they need openssl and
  bash. The tests check their header, their line endings and that
  Qerckhoff flags them.
- The vulnerable example for QK002 uses a literal IV, because a literal
  stored in a variable first is not seen (a known limit since Day 9).

## Next
Tag and publish v0.2.0, then Week 3: Day 15 adds QK007 (unauthenticated
modes) and QK008 (insecure random numbers).
