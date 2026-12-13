#!/bin/bash
# Verify the harness copies are byte-identical to the Linux reference tree
# (tag v7.4-rc3). If the tree is missing ($LINUX_REF, default ~/linux-ref),
# print the fetched-file SHA256s and SKIP: the port README records the
# tag + hashes instead, and the differential gate is the live check.
set -u
fail=0
L=${LINUX_REF:-$HOME/linux-ref}
cd "$(dirname "$0")"
if [ ! -d "$L" ]; then
  echo "SKIP: no reference tree at $L (see README.md for tag + SHA256s)"
  echo "  lib/vsprintf.c          613a57da17080b01bdf5ee1098e2e220950c50aecca29c899f409948b7aa1068"
  echo "  lib/kstrtox.c           62d78d266ff162062f68518e3679fbb7ff79f14e45a8a9aa1891ba7e95a094c2"
  echo "  lib/string_helpers.c    674e41d0f69f197783bc6970fd887a52e2cd92ff7956ac6b2d0bb700c2969535"
  echo "  lib/hexdump.c           8dc7763f4e57463bdd71dbc6c07dabc75c01ac42413c1ae09073794e859c7f2b"
  echo "  lib/uuid.c              bcb3dce5754b705a10fafcb50c9d40ccc54e280e487beddeaa74a4aa1784d357"
  echo "  lib/crypto/siphash.c    0810315533525d0c25528a72a0c7a086b37fcdbb39b3460ab6bc85fe11778a10"
  echo "  kernel/time/timeconv.c  c69e1127e005532b2539171d8f379a5c3301d58a515878dfe5316ae9caad54c8"
  echo "  include/linux/sprintf.h 72a0226d5631211916ccce67a50033e53f0bba043ca39823d4f346179ecff9df"
  exit 0
fi
check() {
  if diff -q "$1" "$L/$2" > /dev/null; then
    echo "$1 identical"
  else
    echo "$1 DIFFERS"
    fail=1
  fi
}
check "lib/vsprintf.c"       "lib/vsprintf.c"
check "lib/kstrtox.c"        "lib/kstrtox.c"
check "string_helpers.c"     "lib/string_helpers.c"
check "hexdump.c"            "lib/hexdump.c"
check "uuid.c"               "lib/uuid.c"
check "siphash.c"            "lib/crypto/siphash.c"
check "timeconv.c"           "kernel/time/timeconv.c"
check "linux/sprintf.h"      "include/linux/sprintf.h"
# errname.c is a one-word adaptation (static dropped from errname()), not
# byte-identical to upstream lib/errname.c; the table is port-local.
echo "errname.c: adaptation (see file header), not diffed"
exit $fail
