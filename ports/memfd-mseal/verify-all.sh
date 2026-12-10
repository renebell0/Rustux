#!/bin/bash
# memfd-mseal port re-verification: generate cases, build the C
# oracle (upstream) and the Rust port, diff them, and check the
# port's formatting. Run from anywhere; the port dir is resolved
# from this script's location.
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 gen_cases.py
python3 diff.py
rustfmt --edition 2021 --check port.rs
echo "memfd-mseal port gate: PASS"
