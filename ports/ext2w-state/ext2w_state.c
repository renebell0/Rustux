#include "ext2w_state.h"
#include <string.h>

int ext2w_open(ext2w_state *st) {
    if (st->mounted || st->s_state != 1) return 0;
    st->s_state = 0;
    st->mounted = 1;
    st->fs_dirty = 0;
    return 1;
}
void ext2w_mutate(ext2w_state *st) {
    if (!st->mounted) return;
    st->fs_dirty = 1;
    st->s_state = 0;
}
int ext2w_sync(ext2w_state *st, int wrote, int flush_ok) {
    if (!st->mounted) return 0;
    if (wrote || st->fs_dirty) {
        st->flushes++;
        if (!flush_ok) return 0;
    }
    return 1;
}
int ext2w_close(ext2w_state *st, int flush_ok) {
    if (!st->mounted) return 0;
    if (!ext2w_sync(st, 0, flush_ok)) return 0;
    st->flushes++; /* clean-mark flush */
    if (!flush_ok) return 0;
    st->s_state = 1;
    st->fs_dirty = 0;
    st->mounted = 0;
    return 1;
}
int ext2w_bounce(uint8_t *disk, uint64_t off, const uint8_t *buf,
                 uint64_t len, int read_fails) {
    uint64_t done = 0;
    if (off + len < off || off + len > 2048) return 0;
    while (done < len) {
        uint64_t pos = off + done;
        uint64_t lba = pos / 512;
        uint64_t insec = pos % 512;
        uint64_t take = 512 - insec;
        uint8_t sec[512];
        if (take > len - done) take = len - done;
        if (insec != 0 || take != 512) {
            if (read_fails) return 0;
            memcpy(sec, disk + lba * 512, 512);
        } else {
            memset(sec, 0, 512);
        }
        memcpy(sec + insec, buf + done, take);
        memcpy(disk + lba * 512, sec, 512);
        done += take;
    }
    return 1;
}
