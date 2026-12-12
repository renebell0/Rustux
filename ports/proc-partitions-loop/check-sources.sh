#!/bin/bash
# Sentinel check: the C reference (loop_name.c) must track upstream
# (~/linux-ref, torvalds/linux HEAD b3b75d4f1) and the Rust port
# must track the fixed kernel lines. If upstream or the kernel
# moves, the port must move with it.
set -euo pipefail
cd "$(dirname "$0")"
fail=0
check() { # file, sentinel
  if ! grep -qF "$2" "$1" 2>/dev/null; then
    echo "DRIFT: sentinel missing in $1: $2"
    fail=1
  fi
}
check "$HOME/linux-ref/drivers/block/loop.c" 'sprintf(disk->disk_name, "loop%d", i);'
check "$HOME/linux-ref/block/genhd.c" '%4d  %7d %10llu %pg'
check "$HOME/linux-ref/block/genhd.c" 'major minor  #blocks  name'
check "../../kernel/src/user.rs" 'nm[..4].copy_from_slice(b"loop");'
check "../../kernel/src/user.rs" 'nm[4] = b'"'"'0'"'"' + i as u8;'
check "../../kernel/src/user.rs" 'proc_part_row(s, 7, i as u32, i as u8, 0, &nm[..5], loop_capacity(i));'
exit $fail
