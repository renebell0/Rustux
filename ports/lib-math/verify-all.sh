#!/bin/bash
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"
for d in wrappers-rs div64-rs int-log-rs gcd-rs lcm-rs int-pow-rs prime-numbers-rs; do
  echo "== $d =="
  (cd "rust/$d" && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
done
echo "== iter_div_u64_rem custom check =="
gcc -shared -fPIC -O2 -I. -o /tmp/libmath-orig.so *.c
python3 check-iter-div.py /tmp/libmath-orig.so rust/div64-rs/target/release/libdiv64_rs.so
