# Day 23: post-quantum key exchange detection

## Built
- `tls_groups.py`: builds a minimal TLS 1.3 ClientHello by hand, offers one
  key exchange group with no key share, and reads the first reply record.
  A HelloRetryRequest naming the group means supported, a refusing alert
  means not supported, anything else is unknown.
- Five groups: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
  X25519Kyber768Draft00 and classical X25519 as a control.
- TLS006 (info): every post-quantum group was refused.
- A "Key exchange groups" section in the text report and a
  `key_exchange_groups` object in the JSON report.
- Tests that need no internet: fake TLS servers on 127.0.0.1 that answer with
  hand-built reply bytes.

## Learned
- A server tells you what it supports even if you never finish the
  handshake: one record is enough.
- A probe needs a control. If classical X25519 does not show as supported on
  a normal server, the probe is wrong, not the server.
- `unknown` is a different answer from `no`, and the finding only fires on
  `no`.

## Stuck on
- Python's `ssl` module cannot say which groups a server accepts, only what
  one connection used, so the byte layout had to be built by hand.

## Limits
- Written from memory of RFC 8446 and the hybrid drafts, checked only against
  fake servers until the manual runs.
- Support is measured, not the server's preference order.
- Only the first reply record is read.
- No finding for a server that offers only the draft group.

## Next
- Day 24: the GitHub Action.
