#!/bin/bash
set -euo pipefail
export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 -c "
import json,os
p='rust/wrappers-rs/rust-anything.json'
c=json.load(open(p)); c['root']=os.getcwd(); json.dump(c,open(p,'w'),indent=2)
"
./check-sources.sh
gcc -O2 -I. -o /tmp/rt_selftest_bin selftest.c && /tmp/rt_selftest_bin
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -1 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
