#!/bin/bash
# Verify the harness copies are byte-identical to the Linux reference tree.
# Best-effort while ~/linux-ref is absent (rung 65 precedent): the C files
# here are the same vendored copies lib-sha verified, and the sha*.c library
# files are byte-identical to ports/lib-sha/sha*.c (checked below).
set -u
fail=0
L=${LINUX_REF:-$HOME/linux-ref}
cd "$(dirname "$0")"
if [ ! -d "$L" ]; then
  echo "check-sources: $L absent — upstream byte-diff skipped (best-effort)"
else
  for pair in \
    "crypto/sha1.inc lib/crypto/sha1.c" \
    "crypto/sha256.inc lib/crypto/sha256.c" \
    "crypto/sha512.inc lib/crypto/sha512.c" \
    "fips-sha.h lib/crypto/fips-sha.h"; do
    set -- $pair
    if diff -q "$1" "$L/$2" > /dev/null; then
      echo "$2 identical"
    else
      echo "$2 DIFFERS"
      fail=1
    fi
  done
  for h in sha1.h sha2.h hmac.h; do
    if diff -q "crypto/$h" "$L/include/crypto/$h" > /dev/null; then
      echo "include/crypto/$h identical"
    else
      echo "include/crypto/$h DIFFERS"
      fail=1
    fi
  done
fi
# In-tree identity: the SHA library files must match the verified lib-sha copies.
for f in sha1.c sha256.c sha512.c; do
  if diff -q "$f" "../lib-sha/$f" > /dev/null; then
    echo "$f identical to ports/lib-sha/$f"
  else
    echo "$f DIFFERS from ports/lib-sha/$f"
    fail=1
  fi
done
exit $fail
