/* userfaultfd-modes differential harness.
 * Verbatim core: core/uffd_model.inc (pure decision logic of the
 * Rustux userfaultfd modes rung, run-570).
 * Reference anchors: _Static_asserts in core/uffd_model.h against
 * <linux/userfaultfd.h>. ~/linux-ref does NOT exist on this machine
 * (see check-sources.sh); no upstream tree is diffed.
 *
 * Single export for rust-anything: uint64_t wrap_uffd(int64_t sel,
 * int64_t spare) — sel picks the scenario, spare salts the PRNG,
 * the digest is returned. The Rust port in
 * rust/wrappers-rs/src/port.rs mirrors the dispatch bit for bit.
 */
#include "core/uffd_model.inc"

/* --- scenario harness -------------------------------------------------- */

static uint64_t rnd_range(uint64_t *s, uint64_t n) {
    return n == 0 ? 0 : uffd_xr(s) % n;
}

/* A small deterministic range table: up to 4 live entries, page
 * aligned starts in [0x1000, 0x9000), lens 1-2 pages, pml4 in
 * {0x10000, 0x20000}, modes in {1, 2, 3}. */
static int rnd_table(uint64_t *s, UffdRange *tab) {
    int n = 0;
    for (int i = 0; i < 8; i++) {
        tab[i].start = 0; tab[i].len = 0; tab[i].pml4 = 0; tab[i].mode = 0;
    }
    int cnt = (int)rnd_range(s, 5);
    for (int k = 0; k < cnt; k++) {
        int i = (int)rnd_range(s, 8);
        tab[i].start = 0x1000 + 0x1000 * rnd_range(s, 8);
        tab[i].len = 0x1000 * (1 + rnd_range(s, 2));
        tab[i].pml4 = (rnd_range(s, 2) == 0) ? 0x10000 : 0x20000;
        tab[i].mode = (uint8_t)(1 + rnd_range(s, 3));
        n++;
    }
    return n;
}

uint64_t wrap_uffd(int64_t sel, int64_t spare) {
    /* uint64 arithmetic throughout: no signed overflow, and the
     * Rust port uses the identical wrapping ops on the same bit
     * patterns (sel/spare as u64). */
    uint64_t seed = 0x9e3779b97f4a7c15ULL
        ^ (((uint64_t)sel + 1) * 0xbf58476d1ce4e5b9ULL)
        ^ (((uint64_t)spare + 1) << 32);
    uint64_t s = seed ? seed : 0x123456789abcdefULL;
    uint64_t acc = 0x243f6a8885a308d3ULL;
    int sc = (int)((uint64_t)sel % 14);
    UffdRange tab[8], other[8];
    uint64_t msg[4];

    switch (sc) {
    case 0: { /* mode validation sweep */
        for (int k = 0; k < 8; k++) {
            uint64_t mode = rnd_range(&s, 16);
            acc = uffd_mix(acc, (uint64_t)(int64_t)uffd_mode_ok(mode));
            acc = uffd_mix(acc, mode);
        }
        break;
    }
    case 1: { /* API negotiation sweep */
        for (int k = 0; k < 8; k++) {
            uint64_t req = rnd_range(&s, 0x20000);
            uint64_t out = 0xdead;
            int rc = uffd_api_negotiate(req, &out);
            acc = uffd_mix(acc, (uint64_t)(int64_t)rc);
            acc = uffd_mix(acc, out);
            acc = uffd_mix(acc, req);
        }
        break;
    }
    case 2: { /* PTE transitions */
        for (int k = 0; k < 8; k++) {
            uint64_t e = (uffd_xr(&s) & 0x000ffffffffff000ULL)
                | rnd_range(&s, 16);
            int w = (int)rnd_range(&s, 2);
            acc = uffd_mix(acc, uffd_wp_pte_set(e));
            acc = uffd_mix(acc, uffd_wp_pte_clear(e, w));
            acc = uffd_mix(acc, uffd_mprot_marker(e, w));
            acc = uffd_mix(acc, e);
        }
        break;
    }
    case 3: { /* event messages */
        for (int k = 0; k < 8; k++) {
            uint8_t kind = (uint8_t)rnd_range(&s, 5);
            uint64_t x = uffd_xr(&s), y = uffd_xr(&s), z = uffd_xr(&s);
            uffd_ev_msg(kind, x, y, z, msg);
            for (int q = 0; q < 4; q++)
                acc = uffd_mix(acc, msg[q]);
            acc = uffd_mix(acc, kind);
        }
        break;
    }
    case 4: { /* register decisions */
        rnd_table(&s, tab);
        rnd_table(&s, other);
        for (int k = 0; k < 4; k++) {
            uint64_t start = 0x1000 + 0x1000 * rnd_range(&s, 8);
            uint64_t len = 0x1000 * (1 + rnd_range(&s, 2));
            uint64_t mode = 1 + rnd_range(&s, 3);
            uint64_t pml4 = (rnd_range(&s, 2) == 0) ? 0x10000 : 0x20000;
            int slot = -1;
            int rc = uffd_reg_decide(tab, 8, other, 8, start, len, mode, pml4, &slot);
            acc = uffd_mix(acc, (uint64_t)(int64_t)rc);
            acc = uffd_mix(acc, (uint64_t)(int64_t)slot);
            acc = uffd_mix(acc, start ^ len ^ mode ^ pml4);
            if (rc == 0) {
                tab[slot].start = start; tab[slot].len = len;
                tab[slot].pml4 = pml4; tab[slot].mode = uffd_reg_store_mode(mode);
            } else if (rc == 1) {
                tab[slot].mode |= uffd_reg_store_mode(mode);
            }
        }
        break;
    }
    case 5: { /* trim decisions */
        rnd_table(&s, tab);
        for (int k = 0; k < 4; k++) {
            int idx = (int)rnd_range(&s, 8);
            uint64_t start = 0x1000 + 0x1000 * rnd_range(&s, 8);
            uint64_t end = start + 0x1000 * (1 + rnd_range(&s, 2));
            int ch = uffd_trim(tab, idx, start, end);
            acc = uffd_mix(acc, (uint64_t)ch);
            acc = uffd_mix(acc, (uint64_t)idx);
            for (int i = 0; i < 8; i++) {
                acc = uffd_mix(acc, tab[i].start);
                acc = uffd_mix(acc, tab[i].len);
                acc = uffd_mix(acc, tab[i].pml4);
                acc = uffd_mix(acc, tab[i].mode);
            }
        }
        break;
    }
    case 6: { /* coverage checks */
        rnd_table(&s, tab);
        for (int k = 0; k < 4; k++) {
            uint64_t start = 0x1000 + 0x1000 * rnd_range(&s, 8);
            uint64_t end = start + 0x1000 * (1 + rnd_range(&s, 2));
            uint64_t mode = rnd_range(&s, 4);
            acc = uffd_mix(acc, (uint64_t)uffd_covered(tab, 8, start, end, mode));
            acc = uffd_mix(acc, start ^ end ^ mode);
        }
        break;
    }
    case 7: { /* copy/continue mode validation */
        for (int k = 0; k < 8; k++) {
            uint64_t mode = rnd_range(&s, 8);
            uint64_t need = 0xdead;
            int rc = uffd_copy_need(mode, &need);
            acc = uffd_mix(acc, (uint64_t)(int64_t)rc);
            acc = uffd_mix(acc, need);
            acc = uffd_mix(acc, (uint64_t)uffd_cont_mode_ok(mode));
            acc = uffd_mix(acc, mode);
        }
        break;
    }
    case 8: { /* fill decisions */
        for (int k = 0; k < 8; k++) {
            int marked = (int)rnd_range(&s, 2);
            int present = (int)rnd_range(&s, 2);
            int kind = (int)rnd_range(&s, 2);
            acc = uffd_mix(acc, (uint64_t)uffd_fill_decide(marked, present, kind));
            acc = uffd_mix(acc, (uint64_t)(marked | (present << 1) | (kind << 2)));
        }
        break;
    }
    case 10: { /* MOVE page decisions + mode validation */
        for (int k = 0; k < 8; k++) {
            uint64_t mode = rnd_range(&s, 16);
            acc = uffd_mix(acc, (uint64_t)(int64_t)uffd_move_mode_ok(mode));
            acc = uffd_mix(acc, (uint64_t)(int64_t)uffd_poison_mode_ok(mode));
            acc = uffd_mix(acc, mode);
            int dp = (int)rnd_range(&s, 2);
            int sp = (int)rnd_range(&s, 2);
            int ah = (int)rnd_range(&s, 2);
            int dz = (int)rnd_range(&s, 2);
            acc = uffd_mix(acc, (uint64_t)(int64_t)uffd_move_page(dp, sp, ah, dz));
            acc = uffd_mix(acc, (uint64_t)(dp | (sp << 1) | (ah << 2) | (dz << 3)));
        }
        break;
    }
    case 11: { /* remap entry relocation + remap/remove messages */
        for (int k = 0; k < 8; k++) {
            uint64_t a = 0x1000 + 0x1000 * rnd_range(&s, 8);
            uint64_t l = 0x1000 * (1 + rnd_range(&s, 2));
            uint64_t old = 0x1000 + 0x1000 * rnd_range(&s, 8);
            uint64_t olen = 0x1000 * (1 + rnd_range(&s, 2));
            uint64_t dst = 0x10000 + 0x1000 * rnd_range(&s, 8);
            uint64_t nlen = 0x1000 * (1 + rnd_range(&s, 2));
            uint64_t ns = 0xdead, nl = 0xdead;
            int rc = uffd_remap_entry(a, l, old, olen, dst, nlen, &ns, &nl);
            acc = uffd_mix(acc, (uint64_t)rc);
            acc = uffd_mix(acc, ns);
            acc = uffd_mix(acc, nl);
            acc = uffd_mix(acc, a ^ l ^ old ^ olen ^ dst ^ nlen);
            uffd_ev_msg(3, old, dst, nlen, msg);
            for (int q = 0; q < 4; q++)
                acc = uffd_mix(acc, msg[q]);
            uffd_ev_msg(4, old, old + olen, 0, msg);
            for (int q = 0; q < 4; q++)
                acc = uffd_mix(acc, msg[q]);
        }
        break;
    }
    case 12: { /* fault classification matrix + addr/ptid */
        for (int k = 0; k < 8; k++) {
            uint64_t mode = rnd_range(&s, 4);
            uint64_t feat = rnd_range(&s, 0x20000);
            int w = (int)rnd_range(&s, 2);
            int pr = (int)rnd_range(&s, 2);
            int mk = (int)rnd_range(&s, 2);
            int ar = (int)rnd_range(&s, 2);
            acc = uffd_mix(acc, (uint64_t)uffd_fault_class(mode, feat, w, pr, mk, ar));
            acc = uffd_mix(acc, mode ^ feat ^ (uint64_t)(w | (pr << 1) | (mk << 2) | (ar << 3)));
            uint64_t addr = 0x5000 + rnd_range(&s, 0x100);
            acc = uffd_mix(acc, uffd_ev_addr(feat, addr));
            acc = uffd_mix(acc, uffd_ev_ptid(feat, 1234));
            acc = uffd_mix(acc, addr);
        }
        break;
    }
    case 13: { /* end-to-end chain 2: WP hole -> async -> remap */
        rnd_table(&s, tab);
        for (int i = 0; i < 8; i++) { other[i].start = 0; other[i].len = 0; other[i].pml4 = 0; other[i].mode = 0; }
        uint64_t start = 0x2000 + 0x1000 * rnd_range(&s, 8);
        uint64_t len = 0x1000;
        uint64_t pml4 = 0x10000;
        int slot = -1;
        int rc = uffd_reg_decide(tab, 8, other, 8, start, len, 2, pml4, &slot);
        acc = uffd_mix(acc, (uint64_t)(int64_t)rc);
        if (rc == 0) {
            tab[slot].start = start; tab[slot].len = len;
            tab[slot].pml4 = pml4; tab[slot].mode = uffd_reg_store_mode(2);
            acc = uffd_mix(acc, tab[slot].mode); /* WP-only, armed: 2|8 */
            int armed = (tab[slot].mode & UFFD_WP_ARMED) != 0;
            int cls = uffd_fault_class(tab[slot].mode & 3, UFFD_FEAT_WP_UNPOP, 1, 0, 0, armed);
            acc = uffd_mix(acc, (uint64_t)cls); /* 3 = park */
            cls = uffd_fault_class(tab[slot].mode & 3, UFFD_FEAT_WP_ASYNC, 1, 0, 0, armed);
            acc = uffd_mix(acc, (uint64_t)cls); /* 4 = async resolve */
            cls = uffd_fault_class(tab[slot].mode & 3, UFFD_FEAT_SIGBUS | UFFD_FEAT_WP_UNPOP, 1, 0, 0, armed);
            acc = uffd_mix(acc, (uint64_t)cls); /* 5 = SIGBUS */
            /* WRITEPROTECT-clear disarms: the hole stops faulting. */
            uint8_t dis = uffd_wp_arm(tab[slot].mode, 0);
            acc = uffd_mix(acc, dis);
            cls = uffd_fault_class(dis & 3, UFFD_FEAT_WP_UNPOP, 1, 0, 0, (dis & UFFD_WP_ARMED) != 0);
            acc = uffd_mix(acc, (uint64_t)cls); /* 0 */
            /* mremap moves the entry; the event carries from/to/len. */
            uint64_t ns = 0, nl = 0;
            int rrc = uffd_remap_entry(tab[slot].start, tab[slot].len, start, len, 0x9000, 0x1000, &ns, &nl);
            acc = uffd_mix(acc, (uint64_t)rrc);
            acc = uffd_mix(acc, ns);
            acc = uffd_mix(acc, nl);
            uffd_ev_msg(3, start, 0x9000, 0x1000, msg);
            for (int q = 0; q < 4; q++)
                acc = uffd_mix(acc, msg[q]);
            /* Exact address + ptid on the moved fault. */
            uint64_t ea = uffd_ev_addr(UFFD_FEAT_EXACT, 0x9007);
            acc = uffd_mix(acc, ea);
            acc = uffd_mix(acc, uffd_ev_ptid(UFFD_FEAT_THREAD_ID, 42));
            uffd_ev_msg(0, UFFD_PF_WRITE | UFFD_PF_WP, ea, 42, msg);
            for (int q = 0; q < 4; q++)
                acc = uffd_mix(acc, msg[q]);
        } else if (rc == 1) {
            acc = uffd_mix(acc, (uint64_t)tab[slot].mode);
        }
        break;
    }
    default: { /* end-to-end chain: register -> WP -> fault -> fill */
        rnd_table(&s, tab);
        for (int i = 0; i < 8; i++) { other[i].start = 0; other[i].len = 0; other[i].pml4 = 0; other[i].mode = 0; }
        uint64_t start = 0x1000 + 0x1000 * rnd_range(&s, 8);
        uint64_t len = 0x1000;
        uint64_t pml4 = 0x10000;
        int slot = -1;
        int rc = uffd_reg_decide(tab, 8, other, 8, start, len, 3, pml4, &slot);
        acc = uffd_mix(acc, (uint64_t)(int64_t)rc);
        if (rc == 0) {
            tab[slot].start = start; tab[slot].len = len;
            tab[slot].pml4 = pml4; tab[slot].mode = 3;
            uint64_t e = 0x1000ULL | UFFD_PRESENT | UFFD_WRITE | UFFD_USER;
            e = uffd_wp_pte_set(e);
            acc = uffd_mix(acc, e);
            /* write fault on the marked leaf inside the range */
            int inrange = (start >= tab[slot].start &&
                           start < tab[slot].start + tab[slot].len);
            uint64_t flags = ((e & UFFD_WP) != 0 && inrange)
                ? (UFFD_PF_WRITE | UFFD_PF_WP) : 0;
            acc = uffd_mix(acc, flags);
            uffd_ev_msg(0, flags, start, 0, msg);
            for (int q = 0; q < 4; q++)
                acc = uffd_mix(acc, msg[q]);
            /* monitor resolves with COPY_MODE_WP -> fill decides */
            uint64_t need = 0;
            int crc = uffd_copy_need(2, &need);
            acc = uffd_mix(acc, (uint64_t)(int64_t)crc);
            acc = uffd_mix(acc, need);
            acc = uffd_mix(acc, (uint64_t)uffd_fill_decide(1, 1, 0));
            /* clear WP, then a plain write proceeds */
            e = uffd_wp_pte_clear(e, 1);
            acc = uffd_mix(acc, e);
        } else if (rc == 1) {
            acc = uffd_mix(acc, (uint64_t)tab[slot].mode);
        }
        break;
    }
    }
    return acc;
}
