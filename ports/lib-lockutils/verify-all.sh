#!/bin/sh
set -e
cd "$(dirname "$0")"
./check-sources.sh
gcc -O2 -I. -o /tmp/lockutils_selftest_bin selftest.c && /tmp/lockutils_selftest_bin | tail -1
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c 2>/dev/null || true
cargo build --release --manifest-path rust/wrappers-rs/Cargo.toml 2>&1 | tail -1
cd rust/wrappers-rs
rust-anything diff . 2>&1 | tail -2
rust-anything gate . 2>&1 | tail -3
