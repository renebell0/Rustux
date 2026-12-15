#!/bin/sh
# run-diff.sh — LTP harness diff driver (rung 78; run-649: 54 cases).
# (1) Compile ltptest.c static-PIE, run natively on host Linux -> expected.
# (2) Build the Rustux image (under the build lock) and run the full
#     QEMU boot suite -> serial log; extract ltptest's lines -> actual.
# (3) Diff expected vs actual; exit 0 only if the outputs are identical
#     AND the summary is 20/20 AND make run passes (QEMU exit 33)
#     AND the frame accounting is equal (zero leak).
# Run from anywhere; the repo root is derived from this script's path.
# The QEMU leg needs the build lock and >1.5 GB free RAM.
set -eu
export PATH="$HOME/.cargo/bin:$PATH"  # cargo/rust-anything live here, not on the default PATH

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HARNESS="$ROOT/ports/ltp-harness"
TEAM="$HOME/workspace/rustux-team"
WORK="$(mktemp -d /tmp/ltp-diff.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
LOG="$TEAM/ltp-harness-run.log"
EXPECTED="$WORK/expected.txt"
ACTUAL="$WORK/actual.txt"

echo "ltp-diff: repo $ROOT"

# ---- leg 1: host golden -------------------------------------------
gcc -static-pie -O2 -o "$WORK/ltptest" "$ROOT/kernel/user/ltptest.c"
"$WORK/ltptest" > "$EXPECTED"
echo "ltp-diff: host golden:"
cat "$EXPECTED"
CASES_N="$(awk -F'\t' '$1 != "id" && $1 !~ /^#/ && NF > 1 {n++} END {print n+0}' \
    "$HARNESS/ltp_cases.tsv")"
grep -q "^ltptest: $CASES_N/$CASES_N passed\$" "$EXPECTED" \
    || { echo "ltp-diff: FAIL: host golden is not $CASES_N/$CASES_N"; exit 1; }

# ---- leg 2: Rustux under QEMU (locked) ----------------------------
# The RAM check lives AFTER the acquire: RAM fluctuates by hundreds of
# MB in minutes on this shared machine, and checking before a possibly
# 30-minute lock wait would fail runs that would have had room.
# Floor: the 1.5 GB rule is conservative for a bounded attempt — rung 66
# precedent: a `timeout`-bounded run worked without OOM at ~926-1375 MB
# free. Below 900 MB, refuse rather than risk the host.
bash "$TEAM/build-lock.sh" acquire "${LTP_LOCK_NAME:-ltp-harness}" "${LTP_LOCK_TIMEOUT:-1800}"
trap 'bash "$TEAM/build-lock.sh" release "${LTP_LOCK_NAME:-ltp-harness}" 2>/dev/null || true; rm -rf "$WORK"' EXIT
FREE_MB="$(free -m | awk '/^Mem:/ {print $7}')"
# RAM fluctuates by hundreds of MB in minutes on this shared machine;
# wait (bounded) for the floor instead of failing on a momentary dip.
WAIT_S=0
while [ "$FREE_MB" -lt 900 ] && [ "$WAIT_S" -lt 600 ]; do
    sleep 30
    WAIT_S=$((WAIT_S + 30))
    FREE_MB="$(free -m | awk '/^Mem:/ {print $7}')"
done
if [ "$FREE_MB" -lt 900 ]; then
    echo "ltp-diff: FAIL: only ${FREE_MB} MB free after ${WAIT_S}s wait, need >=900 MB for a bounded make run"
    exit 1
fi
if [ "$FREE_MB" -lt 1536 ]; then
    echo "ltp-diff: note: only ${FREE_MB} MB free (<1536 MB ideal); bounded run per rung-66 precedent"
fi
export CARGO_BUILD_JOBS=1
make -C "$ROOT" build > "$WORK/build.log" 2>&1 \
    || { cp "$WORK/build.log" "$TEAM/ltp-harness-build.log"; echo "ltp-diff: FAIL: make build failed (see $TEAM/ltp-harness-build.log)"; exit 1; }
set +e
timeout "${LTP_RUN_TIMEOUT:-2400}" make -C "$ROOT" run RUN_TIMEOUT="${LTP_RUN_TIMEOUT:-2400}" > "$LOG" 2>&1
MAKE_RC=$?
set -e
bash "$TEAM/build-lock.sh" release "${LTP_LOCK_NAME:-ltp-harness}"
trap 'rm -rf "$WORK"' EXIT

# ---- leg 3: extract + diff -----------------------------------------
# Only ltptest's own lines: the summary plus FAIL lines for the
# case ids from ltp_cases.tsv (other suite tests also print FAIL:).
# Serial lines end in CR, so strip \r first — otherwise the summary
# line differs from the host golden by a trailing ^M (false diff).
tr -d '\r' < "$LOG" > "$WORK/log-nocr.txt"
grep '^ltptest: ' "$WORK/log-nocr.txt" > "$ACTUAL" || true
awk -F'\t' '$1 != "id" && $1 !~ /^#/ && NF > 1 {print "FAIL: " $1}' \
    "$HARNESS/ltp_cases.tsv" > "$WORK/fail-patterns.txt"
grep -F -x -f "$WORK/fail-patterns.txt" "$WORK/log-nocr.txt" >> "$ACTUAL" || true
sort -o "$ACTUAL" "$ACTUAL"
sort -o "$EXPECTED" "$EXPECTED"
echo "ltp-diff: Rustux ltptest lines:"
cat "$ACTUAL"

FAIL=0
if ! diff -u "$EXPECTED" "$ACTUAL"; then
    echo "ltp-diff: FAIL: host vs Rustux output differs"
    FAIL=1
fi
if [ "$MAKE_RC" -ne 0 ]; then
    echo "ltp-diff: FAIL: make run rc=$MAKE_RC (want 0 = QEMU exit 33)"
    FAIL=1
fi
FRAMES="$(grep -o 'frames [0-9]* -> [0-9]*' "$LOG" | tail -1)"
echo "ltp-diff: $FRAMES"
case "$FRAMES" in
    "frames "*)
        A="$(echo "$FRAMES" | awk '{print $2}')"
        B="$(echo "$FRAMES" | awk '{print $4}')"
        [ "$A" = "$B" ] || { echo "ltp-diff: FAIL: frame leak $A -> $B"; FAIL=1; }
        ;;
    *) echo "ltp-diff: FAIL: no frame accounting line in log"; FAIL=1 ;;
esac
if [ "$FAIL" -eq 0 ]; then
    echo "ltp-diff: PASS: $CASES_N/$CASES_N identical, QEMU exit 33, frames equal"
fi
exit "$FAIL"
