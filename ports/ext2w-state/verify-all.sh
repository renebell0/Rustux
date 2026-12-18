#!/bin/bash
# ext2w-state port: host selftest + original.so + rust-anything
# record/diff/gate. Mirrors ports/pi-futex/verify-all.sh.
set -euo pipefail
export PATH=$HOME/.cargo/bin:$PATH
export CARGO_BUILD_JOBS=1
cd "$(dirname "$0")"
python3 -c "
import json, os
c=json.load(open('rust/wrappers-rs/rust-anything.json'))
c['root']=os.getcwd()
json.dump(c,open('rust/wrappers-rs/rust-anything.json','w'),indent=2)
" 2>/dev/null || true
gcc -O2 -Wall -Wextra -I. -o /tmp/ext2w_state_selftest_bin selftest.c ext2w_state.c && /tmp/ext2w_state_selftest_bin | tail -1
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c ext2w_state.c
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -1 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
