# Day 4: Core data model

## Built
- Added the ruff linter, locally and as a step in CI.
- `Severity`: an ordered enum (INFO to CRITICAL) with `label` and `from_name`.
- `Finding`: a frozen dataclass recording one problem at one place in one file.
- `Rule`: an abstract base class every check will inherit from.
- `RuleRegistry`: a lookup table of rules by id (case-insensitive).
- 17 tests, all passing.

## Learned
- `IntEnum` lets severities be compared, so `--fail-on high` will be easy later.
- `@dataclass(frozen=True)` makes an object read-only after creation.
- An abstract method stops a half-written rule from being created at all.
- A method that returns the class it was given can be used as a decorator.

## Stuck on
- `pip` was "not recognized" because the virtual environment was not
  active in the new terminal. Running `.venv\Scripts\Activate.ps1` fixed it.

## Next
Day 5: a corpus of vulnerable and fixed shell samples, so the rules have
something real to be tested against.