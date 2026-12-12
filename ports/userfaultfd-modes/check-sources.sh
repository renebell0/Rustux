#!/bin/bash
# check-sources — anchor the uffd model against the host uapi header.
# NOTE: ~/linux-ref does NOT exist on this machine and the coordinator
# forbade cloning Linux without asking, so there is NO upstream tree
# to diff against. The anchors below are the host header
# (/usr/include/linux/userfaultfd.h) plus the constants verified by
# hostprobe.c (ioctl numbers, struct sizes). The C model in
# core/uffd_model.h _Static_asserts the same values at compile time;
# this script is the belt-and-braces grep that fails loudly if the
# header ever disagrees.
set -euo pipefail
cd "$(dirname "$0")"
H=/usr/include/linux/userfaultfd.h
[ -f "$H" ] || { echo "MISSING $H"; exit 1; }
grep -q "UFFD_EVENT_PAGEFAULT.*0x12" "$H"
grep -q "UFFD_EVENT_FORK.*0x13" "$H"
grep -q "UFFD_EVENT_REMAP.*0x14" "$H"
grep -q "UFFD_EVENT_REMOVE.*0x15" "$H"
grep -q "UFFD_EVENT_UNMAP.*0x16" "$H"
grep -q "UFFD_FEATURE_EVENT_UNMAP.*(1<<6)" "$H"
grep -q "UFFD_FEATURE_EVENT_REMAP.*(1<<2)" "$H"
grep -q "UFFD_FEATURE_EVENT_REMOVE.*(1<<3)" "$H"
grep -q "UFFD_FEATURE_SIGBUS.*(1<<7)" "$H"
grep -q "UFFD_FEATURE_THREAD_ID.*(1<<8)" "$H"
grep -q "UFFD_FEATURE_EXACT_ADDRESS.*(1<<11)" "$H"
grep -q "UFFD_FEATURE_WP_UNPOPULATED.*(1<<13)" "$H"
grep -q "UFFD_FEATURE_POISON.*(1<<14)" "$H"
grep -q "UFFD_FEATURE_WP_ASYNC.*(1<<15)" "$H"
grep -q "UFFD_FEATURE_MOVE.*(1<<16)" "$H"
grep -q "UFFDIO_WRITEPROTECT" "$H"
grep -q "UFFDIO_CONTINUE" "$H"
grep -q "UFFDIO_MOVE" "$H"
grep -q "UFFDIO_POISON" "$H"
grep -q "UFFDIO_COPY_MODE_WP" "$H"
grep -q "UFFDIO_CONTINUE_MODE_WP" "$H"
grep -q "UFFDIO_MOVE_MODE_ALLOW_SRC_HOLES" "$H"
grep -q "UFFDIO_POISON_MODE_DONTWAKE" "$H"
grep -q "struct uffdio_writeprotect" "$H"
grep -q "struct uffdio_continue" "$H"
grep -q "struct uffdio_move" "$H"
grep -q "struct uffdio_poison" "$H"
if [ -d ~/linux-ref ]; then
  echo "NOTE: ~/linux-ref exists now; the model was NOT diffed against it (header anchors only)"
else
  echo "NOTE: ~/linux-ref absent (coordinator: do not clone without asking); anchors = host header + hostprobe"
fi
echo "check-sources: OK"
