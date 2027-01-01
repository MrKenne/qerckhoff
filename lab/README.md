# Lab demos

Small scripts that show *why* a Qerckhoff rule exists. Each one runs a
vulnerable setup and the safe one side by side, using only `openssl` and
standard tools.

| Script | Rule | What you see |
|---|---|---|
| `qk001_ecb_demo.sh` | QK001 | ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not |
| `qk002_static_iv_demo.sh` | QK002 | a fixed IV makes messages with the same start share the start of their ciphertext |
| `qk004_salt_demo.sh` | QK004 | `-nosalt` gives identical files for the same password, a salt does not |

## Running them

They are bash scripts. Use the Kali VM, WSL, or Git Bash on Windows. They
need `bash`, `openssl`, `od`, `cmp`, `head`, `sort`, `wc` and `tr`.

    bash lab/qk001_ecb_demo.sh

Every script works in a temporary folder that it removes at the end.

## Scanning them

The demos contain the vulnerable commands on purpose, so Qerckhoff flags them:

    qerckhoff scan lab
    qerckhoff explain QK001

These files are educational. The keys and passwords in them are demo values.
Never reuse them.

## qk007_bitflip_demo.sh

Changes an AES-128-CTR message without the key (`0100` becomes `9100`), shows
that decryption accepts it silently. The fix (a MAC) is in the Python demo: a MAC in the same file would silence QK007 on it.
Run it on Kali with `bash lab/qk007_bitflip_demo.sh`. A pure-Python version
that runs anywhere is `python -m qerckhoff.demo_bitflip`.
