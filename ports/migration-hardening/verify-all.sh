#!/bin/bash
# run-593 migration-hardening port gate. Run WITH the build lock
# held (it compiles C and Rust): see ~/workspace/rustux-team/build-lock.sh
set -euo pipefail
source ~/.cargo/env 2>/dev/null || export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$0")"
python3 gen_cases.py
python3 record.py
python3 diff.py
# rust-anything leg (bridge crate lives in rust/mig-rs):
(cd rust/mig-rs && rust-anything record . --count 200 2>&1 | tail -2 \
  && rust-anything build . 2>&1 | tail -1 \
  && rust-anything diff . 2>&1 | tail -2 \
  && rust-anything gate . --held-out-cases 50 2>&1 | tail -3)
echo "migration-hardening port gate: PASS"
