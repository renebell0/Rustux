#!/bin/bash
# End-to-end: source identity, C reference selftest, Rust build,
# differential replay, gate.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")"
export LC_ALL=C

./check-sources.sh

# C side sanity: the reference compiles and its fixed vectors pass.
cc -O1 -w -DNVME_REF_MAIN -o /tmp/nvme-ref-selftest ref_nvme.c
/tmp/nvme-ref-selftest | tail -1

# Independent oracle: Python formulas vs the C reference on the edge
# cases plus 300 seeded random inputs per function (2781 cases).
python3 oracle.py | tail -1

cd rust/wrappers-rs
rust-anything build . 2>&1 | tail -1
rust-anything diff . 2>&1 | tail -2
rust-anything gate . 2>&1 | tail -12
