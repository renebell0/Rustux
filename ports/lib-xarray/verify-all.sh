#!/bin/bash
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"
./check-sources.sh
mkdir -p rust/wrappers-rs/.rust-anything
gcc -O2 -fPIC -shared -I. -o rust/wrappers-rs/.rust-anything/original.so wrappers.c xarray.c
(cd rust/wrappers-rs && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
