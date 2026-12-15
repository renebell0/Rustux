#!/bin/bash
# End-to-end: source identity, C harness build + selftest, recorded-case
# replay under Rust, gate.
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"

./check-sources.sh

# C side sanity: everything compiles and the selftest passes.
gcc -O1 -w -I. -o /tmp/lib-bitmap-str-selftest \
    selftest.c wrappers.c bitmap-str.c bitmap.c find_bit.c kstrtox.c ctype.c \
    shims.c vsprintf-bitmap.c
/tmp/lib-bitmap-str-selftest | tail -1

# Rebuild the recorded original and replay.
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -w -I. -o rust/wrappers-rs/.rust-anything/original.so \
    wrappers.c bitmap-str.c bitmap.c find_bit.c kstrtox.c ctype.c \
    shims.c vsprintf-bitmap.c
(cd rust/wrappers-rs && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 \
    && rust-anything gate . 2>&1 | tail -13)
