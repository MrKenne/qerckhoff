# Day 22: TLS basics

## Built
- `tls_probe.py`: the only module that touches the network. It connects,
  reads the protocol, cipher and certificate, and tries each TLS version
  on its own.
- `tls_assess.py`: pure checks TLS001 to TLS005 (untrusted certificate,
  expiry, legacy protocols, missing TLS 1.3, weak cipher).
- `qerckhoff tls HOST` with `--port`, `--timeout`, `--format text|json`,
  `-o` and `--fail-on`.
- Tests that need no internet: fake probe results, a closed port and a
  plain (non-TLS) server on 127.0.0.1.

## Learned
- Keeping the network in one small module makes everything else testable
  with plain data.
- A handshake that fails tells you little. An untrusted certificate, a
  refused port and a server that does not speak TLS are three different
  errors, and the user should see which one.
- A "no" from a probe can mean "the server refuses" or "this client cannot
  try", so the report has a third answer: not tested.

## Stuck on
- Python returns no certificate details when verification is off, so for an
  untrusted certificate the command connects twice and reports the reason
  instead of the subject and expiry date.

## Limits
- No chain, revocation or key-size checks.
- Key exchange groups are not read yet.
- SSLv3 and older are not probed.
- The checks are not rules: they are not in `explain` or SARIF.

## Next
- Day 23: post-quantum key exchange detection in `tls`.
