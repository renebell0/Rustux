#!/bin/bash
# diff.sh <rustux-make-run-log> — check the ptrtest2/ptrtest lines of
# a Rustux `make run` log against the host record.
# ptrtest2 must report 0 failures (identical to the host record).
# ptrtest must report 0 failures on Rustux (the host record shows 16
# pre-existing divergences — see README.md — so it is NOT diffed
# literally; only the Rustux 0-failure line is required).
# The guest serial log uses CRLF line endings, so the extracted line
# carries a trailing \r that must be stripped before comparing.
# Exits 0 on match, 1 on any mismatch.
set -e
LOG="${1:?usage: diff.sh <rustux-make-run-log>}"
cd "$(dirname "$0")"
fail=0
for t in ptrtest2 ptrtest; do
    line=$(grep -a "^${t}: [0-9]* failures" "$LOG" | tail -1 | tr -d '\r' || true)
    if [ "$line" != "${t}: 0 failures" ]; then
        echo "MISMATCH ${t}: got '${line:-<none>}' (want '${t}: 0 failures')"
        fail=1
    else
        echo "OK ${t}: 0 failures"
    fi
done
# ptrtest2's FAIL lines must be absent; ptrtest's too (both green on Rustux).
# Any other FAIL line is a mismatch — except the known base residuals,
# which appear on the unmodified base too and are unrelated to
# ptrace/wait4:
#   baltest CPU-migration (gate2/gate3/gate4/gate4b/gate4d logs):
#   FAIL: busy tasks spread across >=3 cpus
#   FAIL: at least 2 children ran on >=2 cpus
#   surgeontest cross-site fuzz scan finding 0 sites (timing-dependent;
#   gate4c/gate4d logs; the suite still completes and passes):
#   FAIL: fuzz: scan accepted
#   FAIL: fuzz: meaningful site count
if grep -a "^FAIL: " "$LOG" | tr -d '\r' | grep -a -v -e "^FAIL: busy tasks spread across >=3 cpus$" -e "^FAIL: at least 2 children ran on >=2 cpus$" -e "^FAIL: fuzz: scan accepted$" -e "^FAIL: fuzz: meaningful site count$" | grep -a -q .; then
    echo "MISMATCH: FAIL lines present in the Rustux log (excluding known base residuals):"
    grep -a "^FAIL: " "$LOG" | tr -d '\r' | grep -a -v -e "^FAIL: busy tasks spread across >=3 cpus$" -e "^FAIL: at least 2 children ran on >=2 cpus$" -e "^FAIL: fuzz: scan accepted$" -e "^FAIL: fuzz: meaningful site count$"
    fail=1
fi
exit $fail
