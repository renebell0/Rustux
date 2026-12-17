#include <stdio.h>
#include <string.h>
#include "ext2w_state.h"
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s\n", #c); fails++; } } while (0)
int main(void) {
    ext2w_state st; uint8_t disk[2048]; uint8_t buf[1500];
    memset(&st, 0, sizeof st); st.s_state = 1;
    CHECK(ext2w_open(&st) && st.s_state == 0);
    CHECK(ext2w_sync(&st, 0, 1) && st.flushes == 0);
    ext2w_mutate(&st);
    CHECK(ext2w_sync(&st, 1, 1) && st.flushes == 1 && st.s_state == 0);
    CHECK(!ext2w_sync(&st, 1, 0));
    CHECK(!ext2w_close(&st, 0) && st.mounted);
    CHECK(ext2w_close(&st, 1) && st.s_state == 1 && !st.mounted);
    memset(disk, 0xA5, sizeof disk); memset(buf, 0x3C, sizeof buf);
    CHECK(ext2w_bounce(disk, 100, buf, 1500, 0));
    CHECK(disk[99] == 0xA5 && disk[100] == 0x3C && disk[1599] == 0x3C && disk[1600] == 0xA5);
    CHECK(!ext2w_bounce(disk, 2000, buf, 100, 0));
    CHECK(!ext2w_bounce(disk, 10, buf, 10, 1));
    printf("ext2w-state selftest: %d failures\n", fails);
    return fails;
}
