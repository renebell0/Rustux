#!/bin/bash
# virtio-gpu/GEM port re-verification: host selftest + original.so
# build + rust-anything record/diff/gate. Mirrors
# ports/lib-buddy/verify-all.sh. Run from anywhere; the port dir
# is resolved from this script's location.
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
gcc -O2 -I. -o /tmp/vgpu_selftest_bin selftest.c wrappers.c && /tmp/vgpu_selftest_bin | tail -1
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -1 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
