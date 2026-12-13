#!/bin/bash
# Verify the harness copies are byte-identical to the Linux reference tree.
# Files that are verbatim extracts: seq_buf.c, include/linux/seq_buf.h.
# NOT diffed here by design: seq_file.c (verbatim seq_write/seq_mangle_path
# from fs/seq_file.c plus the d_path() MODEL — the real d_path() walks
# dentries/VFS) and vsprintf_bin.c (vbin/bstr_printf structure + binary
# layout from lib/vsprintf.c, rendering through the shared mini-printer);
# both were verified against upstream source read live (see the port
# README), not by byte-diff.
set -u
fail=0
L=${LINUX_REF:-$HOME/linux-ref}
cd "$(dirname "$0")"
if [ ! -d "$L" ]; then
  echo "linux-ref missing ($L) — source identity check SKIPPED, not failed"
  echo "seq_buf.c / seq_buf.h identity vs v7.4-rc3 is UNVERIFIED in this run;"
  echo "clone the reference tree to re-enable it (see AGENTS.md)."
  exit 0
fi
if diff -q "seq_buf.c" "$L/lib/seq_buf.c" > /dev/null; then
  echo "lib/seq_buf.c identical"
else
  echo "lib/seq_buf.c DIFFERS"
  fail=1
fi
if diff -q "linux/seq_buf.h" "$L/include/linux/seq_buf.h" > /dev/null; then
  echo "include/linux/seq_buf.h identical"
else
  echo "include/linux/seq_buf.h DIFFERS"
  fail=1
fi
exit $fail
