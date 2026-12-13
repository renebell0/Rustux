#!/bin/bash
set -euo pipefail
source ~/.cargo/env
cd "$(dirname "$0")"
./check-sources.sh
(cd rust/wrappers-rs && rust-anything build . 2>&1 | tail -1 && rust-anything diff . 2>&1 | tail -2 && rust-anything gate . 2>&1 | tail -2)
