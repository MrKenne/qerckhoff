# Qerckhoff

An educational static analyzer that finds cryptographic misuse in shell,
Python and C code, explains each finding with a lab demo, and produces a
post-quantum readiness inventory.

The name is a nod to Kerckhoffs's principle (a system should stay secure even
if everything except the key is public) plus a Q for quantum.

!!! warning "Educational use only"
    Qerckhoff is a learning project. It is a lightweight reader, not a full
    parser for each language, so it can miss things and can report things that
    are harmless. The demos use throwaway keys. Never commit real keys.

## What it does

| Command | Purpose |
| --- | --- |
| `qerckhoff scan` | Find misuse (rules QK001 to QK009) and export SARIF |
| `qerckhoff explain` | Explain one rule, with a lab demo |
| `qerckhoff inventory` | List the cryptography a codebase uses (text, JSON, CBOM) |
| `qerckhoff report` | Post-quantum readiness verdict and percentage |
| `qerckhoff tls` | Check a live server's certificate, protocols and key exchange |

There is also a [GitHub Action](action.md) that uploads results to code
scanning.

## Quick start

```powershell
git clone https://github.com/MrKenne/qerckhoff
cd qerckhoff
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
qerckhoff scan corpus\vulnerable --no-config
```

Continue with [Usage](usage.md) and the [rule list](rules.md). The project was
built one day at a time; the [devlog](devlog/index.md) tells that story.
