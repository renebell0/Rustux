#!/bin/sh
# verify-all.sh — LTP harness checks that need no QEMU (rung 78;
# run-649 expanded 20 -> 54 cases).
# (1) gcc -fsyntax-only on ltptest.c; (2) host selftest N/N;
# (3) case-count cross-check: TSV rows == check() calls == N
# (N derived from the TSV, never hardcoded), and
#     every TSV id appears as a check() id in ltptest.c.
# The rust-anything gate is N/A by design: orchestration, not a port.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HARNESS="$ROOT/ports/ltp-harness"
WORK="$(mktemp -d /tmp/ltp-verify.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

gcc -fsyntax-only "$ROOT/kernel/user/ltptest.c"
echo "verify: syntax OK"
TSV_N="$(awk -F'\t' '$1 != "id" && $1 !~ /^#/ && NF > 1 {n++} END {print n+0}' \
    "$HARNESS/ltp_cases.tsv")"
C_N="$(tr '\n' ' ' < "$ROOT/kernel/user/ltptest.c" \
    | grep -o 'check[^;]*"[a-z0-9-]*"' | wc -l)"
[ "$TSV_N" -gt 0 ] || { echo "verify: FAIL: TSV rows=$TSV_N"; exit 1; }
[ "$C_N" = "$TSV_N" ] || { echo "verify: FAIL: check() calls=$C_N (want TSV rows=$TSV_N)"; exit 1; }
gcc -static-pie -O2 -o "$WORK/ltptest" "$ROOT/kernel/user/ltptest.c"
"$WORK/ltptest" > "$WORK/host.txt"
cat "$WORK/host.txt"
grep -q "^ltptest: $TSV_N/$TSV_N passed\$" "$WORK/host.txt" \
    || { echo "verify: FAIL: host golden is not $TSV_N/$TSV_N"; exit 1; }
awk -F'\t' '$1 != "id" && $1 !~ /^#/ && NF > 1 {print $1}' \
    "$HARNESS/ltp_cases.tsv" | sort > "$WORK/tsv-ids.txt"
tr '\n' ' ' < "$ROOT/kernel/user/ltptest.c" \
    | grep -o 'check[^;]*"[a-z0-9-]*"' \
    | sed 's/.*"\([a-z0-9-]*\)"/\1/' | sort > "$WORK/c-ids.txt"
diff -u "$WORK/tsv-ids.txt" "$WORK/c-ids.txt" \
    || { echo "verify: FAIL: TSV ids != ltptest.c ids"; exit 1; }
bash -n "$HARNESS/run-diff.sh"
echo "verify: PASS: syntax + host $TSV_N/$TSV_N + TSV<->C $TSV_N ids identical"
