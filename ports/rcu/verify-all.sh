#!/bin/bash
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"
./check-sources.sh
echo "== host selftest =="
gcc -O2 -Wall -Wextra -o /tmp/rcu-selftest selftest.c rcu.c && /tmp/rcu-selftest
(cd rust/wrappers-rs && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
