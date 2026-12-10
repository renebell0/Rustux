#!/bin/bash
# lib/rbtree port verification: host selftest + original.so build +
# rust-anything record/diff/gate. Mirrors ports/tmpfs/verify-all.sh.
# Run from anywhere; the port dir is resolved from this script's location.
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
# The upstream reference tree is absent on this machine (~/linux-ref
# does not exist); check-sources is best-effort until it is restored.
# The harness copies (rbtree.c, linux/*.h) live in-tree and are what
# the selftest and original.so build against.
if [ -d "${LINUX_REF:-$HOME/linux-ref}" ]; then
  ./check-sources.sh
else
  echo "check-sources: SKIPPED (no \$LINUX_REF tree; harness copies in-tree)"
fi
# rust-anything.json carries the original author's Windows root; point it
# at this checkout for the run (idempotent; the root rewrite is a local
# side effect — restore it with git checkout if it shows up in the diff).
python3 -c "
import json, os
c = json.load(open('rust/wrappers-rs/rust-anything.json'))
c['root'] = os.getcwd()
json.dump(c, open('rust/wrappers-rs/rust-anything.json', 'w'), indent=2)
"
gcc -O2 -I. -o /tmp/rbtree_selftest_bin selftest.c rbtree.c
/tmp/rbtree_selftest_bin | tail -1
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c rbtree.c
# record needs the built Rust library present, so build before recording.
(cd rust/wrappers-rs && rust-anything build . 2>&1 | tail -1 && rust-anything record . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
