#!/bin/bash
# check-sources.sh — the C reference must track the kernel's formulas.
# Fails the port when a constant or formula drifted from nvme.rs.
set -euo pipefail
cd "$(dirname "$0")"
K=../../kernel/src/nvme.rs
fail=0
ck() { # ck <pattern> <file> <what>
    if ! grep -q "$1" "$2"; then
        echo "check-sources: MISSING $3 ($1 not in $2)"; fail=1
    fi
}
ck 'DBL + ((2 \* qid as u64 + cq as u64) \* (4 << dstrd))' "$K" "doorbell formula in nvme.rs"
ck 'const BATCH: usize = 8' "$K" "BATCH=8 in nvme.rs"
ck 'const DSM_MAX: usize = 128' "$K" "DSM_MAX=128 in nvme.rs"
ck '((nsec - done) / 1024).clamp(1, DSM_MAX)' "$K" "DSM ranges formula in nvme.rs"
ck '(n as u16 - 1)' "$K" "write-zeroes nlb-1 in nvme.rs"
ck 'OP_WRITE_ZEROES: u8 = 0x08' "$K" "OP_WRITE_ZEROES in nvme.rs"
ck '0xC0484E41' ../../kernel/src/user.rs "Linux ADMIN_CMD number in user.rs"
ck '0xC0484E43' ../../kernel/src/user.rs "Linux IO_CMD number in user.rs"
ck '0x4E44' ../../kernel/src/user.rs "RESET number in user.rs"
ck '0x4E46' ../../kernel/src/user.rs "RESCAN number in user.rs"
ck '0x4E40' ../../kernel/src/user.rs "ID number in user.rs"
ck '0x127f' ../../kernel/src/user.rs "BLKZEROOUT number in user.rs"
[ "$fail" = 0 ] && echo "check-sources: ok"
exit "$fail"
