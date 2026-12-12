/* selftest — hand checks of the uffd model + scenario digests.
 * Exit 0 on PASS, 1 on any failure. Prints one digest line per
 * scenario (sel 0..9, spare 0) plus a total, so a later run can be
 * diffed textually.
 */
#include <stdio.h>
#include <stdint.h>
#include "core/uffd_model.h"
#include "wrappers.c" /* model (.inc) + scenario harness */

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

int main(void) {
    uint64_t out, msg[4];
    UffdRange tab[8];
    int slot;

    /* mode validation */
    CHECK(uffd_mode_ok(1) == 0);
    CHECK(uffd_mode_ok(2) == 0);
    CHECK(uffd_mode_ok(3) == 0);
    CHECK(uffd_mode_ok(0) == UFFD_EINVAL);
    CHECK(uffd_mode_ok(4) == UFFD_EINVAL);   /* MINOR: no page cache */
    CHECK(uffd_mode_ok(5) == UFFD_EINVAL);
    CHECK(uffd_mode_ok(8) == UFFD_EINVAL);
    CHECK(uffd_mode_ok(0x10) == UFFD_EINVAL);

    /* API negotiation (run-623 feature set 0x1E9CF) */
    CHECK(uffd_api_negotiate(0, &out) == 0 && out == 0x1E9CF);
    CHECK(uffd_api_negotiate(0x1E9CF, &out) == 0 && out == 0x1E9CF);
    CHECK(uffd_api_negotiate(0x02, &out) == 0 && out == 0x1E9CF);
    CHECK(uffd_api_negotiate(0x8000, &out) == 0 && out == 0x1E9CF); /* WP_ASYNC: supported now */
    CHECK(uffd_api_negotiate(0x10, &out) == UFFD_EINVAL); /* MISSING_HUGETLBFS: not supported */
    CHECK(uffd_api_negotiate(0x400, &out) == UFFD_EINVAL); /* MINOR_SHMEM */
    CHECK(uffd_api_negotiate(0x1000, &out) == UFFD_EINVAL); /* WP_HUGETLBFS_SHMEM */
    CHECK(uffd_api_negotiate(1ULL << 30, &out) == UFFD_EINVAL);

    /* stored range mode: WP registrations arm the holes */
    CHECK(uffd_reg_store_mode(1) == 1);
    CHECK(uffd_reg_store_mode(2) == (2 | UFFD_WP_ARMED));
    CHECK(uffd_reg_store_mode(3) == (3 | UFFD_WP_ARMED));
    CHECK(uffd_wp_arm(2 | UFFD_WP_ARMED, 0) == 2);
    CHECK(uffd_wp_arm(2, 1) == (2 | UFFD_WP_ARMED));

    /* PTE transitions: leaf 0x1000 | PRESENT | WRITE | USER */
    uint64_t e = 0x1000ULL | UFFD_PRESENT | UFFD_WRITE | UFFD_USER;
    CHECK(uffd_wp_pte_set(e) == (0x1000ULL | UFFD_PRESENT | UFFD_USER | UFFD_WP));
    CHECK(uffd_wp_pte_clear(uffd_wp_pte_set(e), 1) == e);
    CHECK(uffd_wp_pte_clear(uffd_wp_pte_set(e), 0) == (0x1000ULL | UFFD_PRESENT | UFFD_USER));
    CHECK(uffd_mprot_marker(uffd_wp_pte_set(e), 1) == 0);
    CHECK(uffd_mprot_marker(uffd_wp_pte_set(e), 0) == UFFD_WP);
    /* supervisor/absent leaves untouched */
    CHECK(uffd_wp_pte_set(0x1000ULL | UFFD_PRESENT) == (0x1000ULL | UFFD_PRESENT));
    CHECK(uffd_wp_pte_set(0) == 0);

    /* event messages */
    uffd_ev_msg(0, 3, 0x5000, 0, msg);
    CHECK(msg[0] == 0x12 && msg[1] == 3 && msg[2] == 0x5000 && msg[3] == 0);
    uffd_ev_msg(0, 3, 0x5007, 42, msg);
    CHECK(msg[0] == 0x12 && msg[1] == 3 && msg[2] == 0x5007 && msg[3] == 42);
    uffd_ev_msg(1, 7, 0, 0, msg);
    CHECK(msg[0] == 0x13 && msg[1] == 7 && msg[2] == 0 && msg[3] == 0);
    uffd_ev_msg(2, 0x4000, 0x6000, 0, msg);
    CHECK(msg[0] == 0x16 && msg[1] == 0x4000 && msg[2] == 0x6000 && msg[3] == 0);
    uffd_ev_msg(3, 0x4000, 0x9000, 0x2000, msg);
    CHECK(msg[0] == 0x14 && msg[1] == 0x4000 && msg[2] == 0x9000 && msg[3] == 0x2000);
    uffd_ev_msg(4, 0x4000, 0x5000, 0, msg);
    CHECK(msg[0] == 0x15 && msg[1] == 0x4000 && msg[2] == 0x5000 && msg[3] == 0);

    /* fault address / ptid words */
    CHECK(uffd_ev_addr(0, 0x5007) == 0x5000);
    CHECK(uffd_ev_addr(UFFD_FEAT_EXACT, 0x5007) == 0x5007);
    CHECK(uffd_ev_ptid(0, 42) == 0);
    CHECK(uffd_ev_ptid(UFFD_FEAT_THREAD_ID, 42) == 42);

    /* MOVE / POISON modes and one-page decisions */
    CHECK(uffd_move_mode_ok(0) == 0 && uffd_move_mode_ok(7) == 0 && uffd_move_mode_ok(8) == UFFD_EINVAL);
    CHECK(uffd_poison_mode_ok(0) == 0 && uffd_poison_mode_ok(1) == 0 && uffd_poison_mode_ok(2) == UFFD_EINVAL);
    CHECK(uffd_move_page(0, 1, 0, 0) == 0); /* present src, free dst: move */
    CHECK(uffd_move_page(1, 1, 0, 0) == UFFD_EEXIST); /* mapped dst */
    CHECK(uffd_move_page(0, 1, 0, 1) == UFFD_EEXIST); /* poisoned dst */
    CHECK(uffd_move_page(0, 0, 0, 0) == UFFD_ENOENT); /* hole, no flag */
    CHECK(uffd_move_page(0, 0, 1, 0) == 1); /* hole, flag: skip */

    /* remap entry relocation */
    uint64_t ns, nl;
    CHECK(uffd_remap_entry(0x2000, 0x2000, 0x2000, 0x2000, 0x9000, 0x3000, &ns, &nl) == 0
          && ns == 0x9000 && nl == 0x3000); /* whole VMA: stretches to new_len */
    CHECK(uffd_remap_entry(0x2000, 0x4000, 0x3000, 0x2000, 0x9000, 0x2000, &ns, &nl) == 0
          && ns == 0x9000 && nl == 0x2000); /* partial: moved intersection only */
    CHECK(uffd_remap_entry(0x2000, 0x1000, 0x8000, 0x1000, 0x9000, 0x1000, &ns, &nl) == 1);
    /* no overlap */

    /* fault classification */
    CHECK(uffd_fault_class(1, 0, 0, 0, 0, 0) == 1); /* missing read: park */
    CHECK(uffd_fault_class(1, UFFD_FEAT_SIGBUS, 0, 0, 0, 0) == 5); /* missing + SIGBUS */
    CHECK(uffd_fault_class(3, 0, 1, 0, 0, 0) == 1); /* MISSING wins over WP */
    CHECK(uffd_fault_class(2, 0, 1, 1, 1, 0) == 2); /* WP present: park */
    CHECK(uffd_fault_class(2, UFFD_FEAT_WP_ASYNC, 1, 1, 1, 0) == 4); /* WP async: resolve */
    CHECK(uffd_fault_class(2, UFFD_FEAT_WP_UNPOP, 1, 0, 0, 1) == 3); /* WP hole, armed: park */
    CHECK(uffd_fault_class(2, UFFD_FEAT_WP_UNPOP, 1, 0, 0, 0) == 0); /* WP hole, disarmed: none */
    CHECK(uffd_fault_class(2, 0, 0, 0, 0, 1) == 0); /* WP hole, read fault: none */
    CHECK(uffd_fault_class(2, UFFD_FEAT_WP_UNPOP, 1, 0, 0, 1) == 3);
    CHECK(uffd_fault_class(2, UFFD_FEAT_SIGBUS | UFFD_FEAT_WP_UNPOP, 1, 0, 0, 1) == 5);

    /* register decisions */
    for (int i = 0; i < 8; i++) { tab[i].start = 0; tab[i].len = 0; tab[i].pml4 = 0; tab[i].mode = 0; }
    CHECK(uffd_reg_decide(tab, 8, NULL, 0, 0x2000, 0x1000, 1, 0x10000, &slot) == 0 && slot == 0);
    tab[0].start = 0x2000; tab[0].len = 0x1000; tab[0].pml4 = 0x10000; tab[0].mode = 1;
    /* contained, same mm -> MERGE */
    CHECK(uffd_reg_decide(tab, 8, NULL, 0, 0x2000, 0x1000, 2, 0x10000, &slot) == 1 && slot == 0);
    /* partial overlap, same mm -> EINVAL */
    CHECK(uffd_reg_decide(tab, 8, NULL, 0, 0x2800, 0x1000, 1, 0x10000, &slot) == UFFD_EINVAL);
    /* same range, other mm -> INSERT (no clash) */
    CHECK(uffd_reg_decide(tab, 8, NULL, 0, 0x2000, 0x1000, 1, 0x20000, &slot) == 0 && slot == 1);
    /* cross-object: another object holds this mm's range -> EINVAL */
    UffdRange other[1] = { { 0x2000, 0x1000, 0x10000, 1 } };
    CHECK(uffd_reg_decide(tab, 8, other, 1, 0x2000, 0x1000, 1, 0x10000, &slot) == UFFD_EINVAL);

    /* trim */
    tab[0].start = 0x2000; tab[0].len = 0x2000; tab[0].pml4 = 0x10000; tab[0].mode = 3;
    tab[1].start = 0; tab[1].len = 0; tab[1].pml4 = 0; tab[1].mode = 0;
    CHECK(uffd_trim(tab, 0, 0x3000, 0x4000) == 1);
    CHECK(tab[0].start == 0x2000 && tab[0].len == 0x1000);
    CHECK(tab[1].start == 0 && tab[1].len == 0); /* tail cut: no split */
    /* reset and test a real middle split */
    tab[0].start = 0x2000; tab[0].len = 0x4000; tab[0].pml4 = 0x10000; tab[0].mode = 3;
    tab[1].start = 0; tab[1].len = 0;
    CHECK(uffd_trim(tab, 0, 0x3000, 0x4000) == 1);
    CHECK(tab[0].start == 0x2000 && tab[0].len == 0x1000);
    CHECK(tab[1].start == 0x4000 && tab[1].len == 0x2000 && tab[1].pml4 == 0x10000 && tab[1].mode == 3);
    /* whole-range drop */
    CHECK(uffd_trim(tab, 1, 0x4000, 0x6000) == 1 && tab[1].start == 0);
    /* no overlap -> no-op */
    CHECK(uffd_trim(tab, 0, 0x8000, 0x9000) == 0);

    /* coverage */
    tab[0].start = 0x2000; tab[0].len = 0x1000; tab[0].pml4 = 0x10000; tab[0].mode = 3;
    tab[1].start = 0x3000; tab[1].len = 0x1000; tab[1].pml4 = 0x10000; tab[1].mode = 1;
    CHECK(uffd_covered(tab, 8, 0x2000, 0x4000, 1) == 1);
    CHECK(uffd_covered(tab, 8, 0x2000, 0x4000, 2) == 0); /* second half lacks WP */
    CHECK(uffd_covered(tab, 8, 0x2000, 0x4000, 0) == 1);
    CHECK(uffd_covered(tab, 8, 0x2000, 0x5000, 1) == 0);

    /* copy/continue modes */
    uint64_t need = 0;
    CHECK(uffd_copy_need(0, &need) == 0 && need == 1);
    CHECK(uffd_copy_need(2, &need) == 0 && need == 3);
    CHECK(uffd_copy_need(4, &need) == UFFD_EINVAL);
    CHECK(uffd_cont_mode_ok(0) == 0 && uffd_cont_mode_ok(3) == 0 && uffd_cont_mode_ok(4) == UFFD_EINVAL);

    /* fill decisions */
    CHECK(uffd_fill_decide(1, 1, 0) == 1); /* marked page + COPY -> EEXIST */
    CHECK(uffd_fill_decide(0, 1, 0) == 0);
    CHECK(uffd_fill_decide(1, 1, 1) == 2); /* marked + CONTINUE+WP -> wake only */
    CHECK(uffd_fill_decide(0, 0, 1) == 0);

    /* scenario digests */
    uint64_t total = 0;
    for (int64_t sel = 0; sel < 14; sel++) {
        uint64_t d = wrap_uffd(sel, 0);
        printf("scenario %lld digest %llu\n", (long long)sel, (unsigned long long)d);
        total = uffd_mix(total, d);
    }
    printf("SELFTEST %s total %llu\n", fails == 0 ? "PASS" : "FAIL", (unsigned long long)total);
    return fails == 0 ? 0 : 1;
}
