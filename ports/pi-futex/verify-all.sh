#!/bin/bash
# pi-futex port re-verification: host selftest + original.so
# build + rust-anything record/diff/gate. Mirrors
# ports/perf-sampling/verify-all.sh.
set -euo pipefail
export PATH=$HOME/.cargo/bin:$PATH
export CARGO_BUILD_JOBS=1
cd "$(dirname "$0")"
python3 -c "
import json
c=json.load(open('rust/wrappers-rs/rust-anything.json'))
import os
c['root']=os.getcwd()
json.dump(c,open('rust/wrappers-rs/rust-anything.json','w'),indent=2)
" 2>/dev/null || true
gcc -O2 -Wall -Wextra -I. -o /tmp/pi_chain_selftest_bin selftest.c pi_chain.c && /tmp/pi_chain_selftest_bin | tail -1
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c pi_chain.c
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -1 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
