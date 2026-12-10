#!/bin/bash
# End-to-end: source identity, C harness build + selftest, Rust build,
# differential replay, gate.
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"
export LC_ALL=C

./check-sources.sh

# C side sanity: the glue tables + library compile, and the selftest passes.
cc -O1 -w -I. -Ilinux -o /tmp/lib-shash-selftest selftest.c sha1.c sha256.c sha512.c glue_sha1.c glue_sha256.c glue_sha512.c wrappers.c
/tmp/lib-shash-selftest | tail -1

cd rust/wrappers-rs
rust-anything build . 2>&1 | tail -1
rust-anything diff . 2>&1 | tail -2
rust-anything gate . 2>&1 | tail -12
