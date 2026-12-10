#!/bin/bash
# Full gate for the iouring-ops port: sentinel check, C selftest,
# record (deterministic inputs -> cases.jsonl from the built original),
# rust-anything build/diff/gate.
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 -c "
import json
c=json.load(open('rust/wrappers-rs/rust-anything.json'))
import os
c['root']=os.getcwd()
json.dump(c,open('rust/wrappers-rs/rust-anything.json','w'),indent=2)
" 2>/dev/null || true
./check-sources.sh
gcc -O2 -Wall -Wextra -o /tmp/iouring_selftest_bin selftest.c && /tmp/iouring_selftest_bin | tail -1
python3 gen_cases.py
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -o rust/wrappers-rs/.rust-anything/original.so wrappers.c
(cd rust/wrappers-rs && rust-anything record --inputs inputs.jsonl --count 100 . 2>&1 | tail -2 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
