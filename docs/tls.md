# TLS check

```powershell
qerckhoff tls example.com
qerckhoff tls example.com:8443 --timeout 10
qerckhoff tls example.com --format json -o tls.json
qerckhoff tls example.com --fail-on low
```

Connects to a live server, with Python's `ssl` module for the certificate and
protocols, and with a hand-built probe for key exchange groups.

| Check | Severity | Meaning |
| --- | --- | --- |
| TLS001 | high | Certificate not trusted |
| TLS002 | medium or high | Certificate expires within 30 days, or is expired |
| TLS003 | high | TLS 1.0 or 1.1 accepted |
| TLS004 | low | TLS 1.3 not supported |
| TLS005 | high | Weak negotiated cipher |
| TLS006 | info | No post-quantum key exchange group supported |

Exit codes: **0** nothing at or above `--fail-on`, **1** findings, **2** the
connection failed. `--fail-on` defaults to `info`, so a server without
post-quantum key exchange exits 1. Use `--fail-on low` to ignore TLS006.

## Post-quantum key exchange

The probe offers one group at a time in a minimal TLS 1.3 ClientHello with an
empty key share, and reads only the first reply. The groups are the hybrids
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, the draft name
X25519Kyber768Draft00, and classical X25519 as a control. Each group is
reported as supported, not supported or unknown.

## Limits

- An untrusted certificate gives no subject or expiry from Python.
- "not tested" for a protocol means the local OpenSSL could not try it.
- No chain, revocation or key-size checks, and no SSLv3.
- The post-quantum probe is hand-built and reads only the first reply record.
  Anything unexpected is reported as unknown, not as a failure.
