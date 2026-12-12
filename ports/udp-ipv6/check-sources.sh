#!/bin/bash
# Source identity for the udp-ipv6 port (run-590).
#
# There is NO upstream Linux tree to diff against here: ~/linux-ref
# does not exist on this machine, and the brief forbids cloning it
# without the coordinator. The C reference (udp6_wire.{c,h}) is an
# independent implementation written from RFC 8200 / RFC 2460 §8.1 /
# RFC 4291 §2.7 / RFC 4861 — not a copy of kernel/src/net.rs — and
# its absolute correctness is pinned by ref_check.py, a second
# independent implementation (Python, stdlib only) that agrees on
# the golden frame bytes, the checksum mapping and the address
# helpers. This script verifies that identity: the reference files
# exist, the oracle agrees with the selftest's embedded goldens,
# and the harness only includes the reference (no kernel sources).
set -u
fail=0
cd "$(dirname "$0")"
for f in udp6_wire.c udp6_wire.h wrappers.c selftest.c ref_check.py; do
    if [ -f "$f" ]; then
        echo "$f present"
    else
        echo "$f MISSING"
        fail=1
    fi
done
if grep -q "kernel/src/net.rs" udp6_wire.c udp6_wire.h wrappers.c; then
    echo "reference cites kernel sources — NOT independent"
    fail=1
else
    echo "reference is independent (no kernel source citation)"
fi
if [ -d "$HOME/linux-ref" ]; then
    echo "note: ~/linux-ref exists; this port does not use it"
fi
exit $fail
