#!/bin/bash
# Full gate for the proc-partitions-loop port (run-625): sentinel
# check, C selftest, record (deterministic inputs -> cases.jsonl
# from the built original), rust-anything build/diff/gate.
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 -c "
import json, os
p = 'rust/loop-name-rs/rust-anything.json'
c = json.load(open(p))
c['root'] = os.getcwd()
json.dump(c, open(p, 'w'), indent=2)
" 2>/dev/null || true
./check-sources.sh
gcc -O2 -Wall -Wextra -o /tmp/loopname_selftest_bin selftest.c loop_name.c && /tmp/loopname_selftest_bin | tail -1
mkdir -p rust/loop-name-rs/.rust-anything
gcc -O2 -fPIC -shared -o rust/loop-name-rs/.rust-anything/original.so wrappers.c loop_name.c
(cd rust/loop-name-rs && rust-anything record --inputs inputs.jsonl --count 100 . 2>&1 | tail -3 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -3)
