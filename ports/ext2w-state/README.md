# ports/ext2w-state — ext2w state/flush/bounce core (run-663)

Distilled port of the decision core restored in
`kernel/src/ext2w.rs` after the maintainer's #56 review:
rw-mount clears the VALID bit in `s_state` eagerly (Linux
`fs/ext2/super.c` `ext2_sync_fs`), `sync()` flushes the device
when it moved data and never marks clean, only `close()`
(unmount) marks clean + flushes, and byte-granular sector
writes read-modify-write partial sectors.

Verify: `./verify-all.sh` — host selftest, `original.so`,
rust-anything record/diff/gate.
