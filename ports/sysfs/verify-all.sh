#!/bin/bash
# sysfs port re-verification: host selftest + original.so build +
# rust-anything record/diff/gate. Mirrors ports/tmpfs/verify-all.sh.
# Run from anywhere; the port dir is resolved from this script's location.
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
gcc -O2 -I. -o /tmp/sysfs_selftest_bin selftest.c && /tmp/sysfs_selftest_bin | tail -1
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c
# The gate replays against the built cdylib — build it first (the
# gate errors "no built library" without this step).
(cd rust/wrappers-rs && rust-anything build . 2>&1 | tail -1)
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
