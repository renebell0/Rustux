#!/bin/bash
# run-584 load metric — record/diff/gate for ports/load-metric.
# Reference: independent C transcription of the Linux loadavg /
# find_busiest_group spec, verified against the v7.4-rc3 tree at
# ~/linux-ref (see README.md). Port: the kernel's own
# kernel/src/load.rs, driven through hosttest.rs. Gate: record
# 100% diff + unit tests + fmt-clean + no unsafe in the port.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")"

python3 gen_cases.py
gcc -O2 -Wall -Wextra -o /tmp/load_ref loadavg_ref.c
# --cap-lints allow: the harness does not use every kernel-side
# helper (cpu_load, LOAD_FREQ_TICKS live in user.rs); the kernel
# clippy gate is the real lint check for those.
rustc --cap-lints allow --edition 2021 -O -o /tmp/load_host hosttest.rs
/tmp/load_ref < cases.txt > /tmp/load_ref.out
/tmp/load_host < cases.txt > /tmp/load_host.out
N=$(wc -l < cases.txt)
if cmp -s /tmp/load_ref.out /tmp/load_host.out; then
    echo "diff: $N/$N cases exact"
else
    echo "diff: MISMATCH"; diff /tmp/load_ref.out /tmp/load_host.out | head -20; exit 1
fi
rustc --cap-lints allow --edition 2021 --test -o /tmp/load_hosttest hosttest.rs
/tmp/load_hosttest 2>&1 | tail -2
rustfmt --edition 2021 --check ../../kernel/src/load.rs
if grep -nE '\bunsafe\s*(\{|\(|fn)' ../../kernel/src/load.rs hosttest.rs; then
    echo "unsafe check: FOUND unsafe"; exit 1
fi
echo "gate: PASSED (record $N/$N, unit tests, fmt, no unsafe)"
