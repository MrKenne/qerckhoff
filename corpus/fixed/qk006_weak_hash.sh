#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK006

# Fix: use a modern hash such as SHA-256.
openssl dgst -sha256 release.tar.gz > release.sha256