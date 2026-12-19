#!/usr/bin/env bash
# EDUCATIONAL SAMPLE - dummy data only. Qerckhoff reads this file; it is never run.
# qerckhoff-target: QK006

# Problem: MD5 and SHA-1 have known collision attacks, so they are no longer
# safe for integrity checks.
openssl dgst -md5 release.tar.gz > release.md5
openssl dgst -sha1 release.tar.gz > release.sha1