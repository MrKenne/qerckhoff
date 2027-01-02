# Day 27: MkDocs documentation site

## Built
- `mkdocs.yml` and `requirements-docs.txt`: the Material theme, with the nav
  listed in plain one-level form so tests can read it without PyYAML.
- Nine pages in `docs/`: home, usage, rules, inventory and readiness, TLS
  check, GitHub Action, demos, dogfooding results and a devlog index.
- The devlog index is generated from the first line of each `day-NN.md`.
- `.github/workflows/docs.yml`: builds on every push and pull request, and
  runs `mkdocs gh-deploy` on pushes to `main`.
- `tests/test_docs.py`: every nav page exists, every rule and TLS check is
  documented, relative links resolve, and the devlog index lists every day.

## Learned
- A docs site is another thing that can rot, so the tests check it the way
  code is checked: missing pages, broken links and stale lists fail the build.
- The Pages source has to be set once in the repository settings. A workflow
  cannot do that for a branch deploy.
- Dependencies for docs stay out of the package: a user of the scanner does
  not need MkDocs.

## Stuck on
- Nothing blocking. I could not confirm that MkDocs and the Material theme
  install on Python 3.15, so CI builds with 3.12.

## Limits
- The build is not `--strict`, so MkDocs warnings do not fail it yet.
- The username placeholders were replaced afterwards with the real GitHub username.
- The rules page is written by hand, so it can drift from `qerckhoff explain`.

## Next
- Day 28: hardening. Fix what dogfooding and the Step 8 checks showed, and
  consider `mkdocs build --strict`.
