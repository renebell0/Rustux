/* ext2w state/flush/bounce decision core (run-663).
 * Distilled from kernel/src/ext2w.rs and Linux fs/ext2/super.c:
 * rw mount clears EXT2_VALID_FS, sync never restores it and
 * flushes the device when it moved data, only unmount marks
 * clean; byte-granular sector writes preserve untouched bytes. */
#ifndef EXT2W_STATE_H
#define EXT2W_STATE_H
#include <stdint.h>

typedef struct {
    int mounted;
    int fs_dirty;
    uint16_t s_state; /* 1 = VALID/clean, 0 = mounted rw */
    uint64_t flushes;
} ext2w_state;

/* open: refuse unless clean; stamp not-clean eagerly. */
int ext2w_open(ext2w_state *st);
/* first mutation keeps VALID cleared in the cached sb. */
void ext2w_mutate(ext2w_state *st);
/* sync: flush iff wrote||fs_dirty; never marks clean. */
int ext2w_sync(ext2w_state *st, int wrote, int flush_ok);
/* close: sync, then clean mark + flush; failure stays dirty. */
int ext2w_close(ext2w_state *st, int flush_ok);
/* bounce write over a 2048-byte disk; 0 on range/read failure. */
int ext2w_bounce(uint8_t *disk, uint64_t off, const uint8_t *buf,
                 uint64_t len, int read_fails);
#endif
