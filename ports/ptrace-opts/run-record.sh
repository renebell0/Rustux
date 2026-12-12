#!/bin/bash
# run-record.sh — rebuild ptrtest2/ptrtest from kernel/user with the
# Makefile rule and run them on the HOST, refreshing record/host_*.out.
# Needs root: the execl dummies live at absolute /ptrtest2 + /ptrtest.
# Run from the worktree root.
set -e
cd "$(dirname "$0")/../.."
gcc -static-pie -O2 -o /tmp/ptrtest2 kernel/user/ptrtest2.c
gcc -static-pie -O2 -o /tmp/ptrtest kernel/user/ptrtest.c
cp /tmp/ptrtest2 /ptrtest2
cp /tmp/ptrtest /ptrtest
timeout 60 /tmp/ptrtest2 > ports/ptrace-opts/record/host_ptrtest2.out 2>&1 || true
timeout 60 /tmp/ptrtest > ports/ptrace-opts/record/host_ptrtest.out 2>&1 || true
echo "ptrtest2: $(tail -1 ports/ptrace-opts/record/host_ptrtest2.out)"
echo "ptrtest:  $(tail -1 ports/ptrace-opts/record/host_ptrtest.out)"
echo "NOTE: ptrtest shows 16 failures on the host by design (see README.md);"
echo "only ptrtest2 (0 failures) is the host==Rustux comparison."
