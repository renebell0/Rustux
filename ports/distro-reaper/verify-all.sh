#!/bin/bash
# record -> diff for klib::reaper::choose_reaper (run-657).
# ref.c is the independent transcription of linux-ref v7.4-rc3
# kernel/exit.c find_new_reaper (+ the declared armed-pid-1
# divergence); harness.rs includes the shipped klib module.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
rust-anything --version
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gcc -O2 -Wall -Wextra -o "$tmp/ref" ref.c
"$tmp/ref" > record/ref.out
rustc -O -o "$tmp/harness" harness.rs
"$tmp/harness" > "$tmp/harness.out"
if diff -u record/ref.out "$tmp/harness.out"; then
    echo "distro-reaper diff: $(tail -1 record/ref.out) exact"
else
    echo "distro-reaper diff: MISMATCH" >&2
    exit 1
fi
