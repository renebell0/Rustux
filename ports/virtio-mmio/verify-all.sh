#!/bin/bash
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 -c "
import json, os
c=json.load(open('rust/wrappers-rs/rust-anything.json'))
c['root']=os.getcwd()
json.dump(c,open('rust/wrappers-rs/rust-anything.json','w'),indent=2)
" 2>/dev/null || true
./check-sources.sh
gcc -O2 -Wall -Wextra -I. -o /tmp/mmio_selftest_bin selftest.c && timeout 120 /tmp/mmio_selftest_bin 2>/dev/null | tail -1
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -2 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2 && cargo test --release 2>&1 | tail -3)
