#!/bin/bash
# verify-all — userfaultfd-modes port gate (run-570).
# record -> port -> diff -> gate, plus the C selftest, the hostprobe
# constants check and the Rust unit tests. No kernel build, no QEMU:
# this is the host-side gate; the kernel gate (cargo test -p klib,
# clippy, make run) needs the build lock and runs separately.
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
gcc -O2 -Wall -Wextra -I. -o /tmp/uffd_selftest_bin selftest.c && timeout 120 /tmp/uffd_selftest_bin 2>/dev/null | tail -1
gcc -O2 -Wall -Wextra -I. -o /tmp/uffd_hostprobe_bin hostprobe.c && timeout 60 /tmp/uffd_hostprobe_bin 2>/dev/null | tail -3
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c
(cd rust/wrappers-rs && rust-anything record . 2>&1 | tail -2 && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2 && cargo test --release 2>&1 | tail -3)
