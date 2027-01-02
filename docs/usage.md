# Usage

Qerckhoff is installed from a clone (`pip install -e .`). Every command also
works as `python -m qerckhoff ...`.

## Commands

| Command | Summary |
| --- | --- |
| `qerckhoff scan PATH` | Scan a file or folder for rules QK001 to QK009 |
| `qerckhoff explain QK001` | Explain one rule |
| `qerckhoff inventory PATH` | Inventory the cryptography in use |
| `qerckhoff report PATH` | Post-quantum readiness report |
| `qerckhoff tls HOST` | Check a live TLS server |

## scan

```powershell
qerckhoff scan src
qerckhoff scan . --format json
qerckhoff scan . --format sarif -o qerckhoff.sarif
qerckhoff scan . --fail-on medium
```

Options:

- `--format text|json|sarif` chooses the output. Text is the default.
- `-o FILE` writes the report to a file instead of the screen.
- `--fail-on LEVEL` is the lowest severity that gives exit code 1
  (default `high`).
- `--config FILE` uses a specific `.qerckhoff.toml`. `--no-config` ignores it.

Exit codes: **0** clean, **1** findings at or above `--fail-on`, **2** error
(for example a path that does not exist).

Files with the suffixes `.sh`, `.bash`, `.py`, `.c` and `.h` are scanned.

## Configuration

A `.qerckhoff.toml` in the folder you run from can exclude paths:

```
[scan]
exclude = ["lab", "corpus", "tests"]
```

The config file is not searched for in parent folders.

## explain

```powershell
qerckhoff explain QK001
```

Prints what the rule flags, why it matters, and how to fix it. See the
[rule list](rules.md).

## Other commands

- [Inventory and readiness](inventory.md): `inventory` and `report`.
- [TLS check](tls.md): `tls`.
