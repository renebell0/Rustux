#!/bin/bash
# Verify the RCU reference sources.  Unlike the extraction ports, this
# port has no upstream tree to diff against: rcu.c/rcu.h are an
# independent from-spec model of the documented RCU semantics (see
# ports/rcu/README.md), not an extraction of kernel/rcu/tree.c.  This
# script asserts the provenance marker is present and the files exist.
set -u
fail=0
cd "$(dirname "$0")"
for f in rcu.c rcu.h wrappers.c selftest.c; do
  if [ -f "$f" ]; then
    echo "$f present"
  else
    echo "$f MISSING"
    fail=1
  fi
done
if grep -q "PROVENANCE" rcu.h; then
  echo "rcu.h provenance marker present (from-spec model, not an extraction)"
else
  echo "rcu.h provenance marker MISSING"
  fail=1
fi
exit $fail
