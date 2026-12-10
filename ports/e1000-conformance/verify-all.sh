#!/bin/bash
# verify-all.sh — e1000 conformance port gate (run-585).
# Record (531 cases: 200 generated/fn + 31 boundary cases in
# extra-cases.jsonl) -> Rust port -> diff 100% -> gate.
# The "original" is the datasheet-derived C reference e1000_ref.c
# (Intel 82574 Datasheet rev 3.3); ~/linux-ref does not exist on
# this machine, so there is no upstream C tree to record against.
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
CRATE=rust/e1000-ref-rs

echo "== fmt =="
cargo fmt --check -p e1000-ref-rs --manifest-path "$CRATE/Cargo.toml"

echo "== unit tests =="
cargo test --quiet --manifest-path "$CRATE/Cargo.toml"

echo "== unsafe/stub check =="
# Only port.rs is hand-written: it must stay #![forbid(unsafe_code)]
# with no stubs. lib.rs is rust-anything-generated FFI glue whose
# #[unsafe(no_mangle)] attributes are not unsafe code.
if grep -n "unimplemented!\|todo!\|panic!\|unsafe " "$CRATE/src/port.rs"; then
    echo "FAIL: unsafe/stub code in port.rs" >&2; exit 1
fi

echo "== rust-anything build/diff/gate =="
(cd "$CRATE" && rust-anything build . 2>&1 | tail -1)
(cd "$CRATE" && rust-anything diff . 2>&1 | tail -3)
(cd "$CRATE" && rust-anything gate . 2>&1 | tail -3)
echo "GATE PASSED"
