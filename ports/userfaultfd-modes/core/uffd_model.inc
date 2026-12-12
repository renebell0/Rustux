/* uffd_model — C reference for the Rustux userfaultfd modes rung.
 * Mirrors kernel/src/user.rs (run-570) decision for decision.
 */
#include "uffd_model.h"

int uffd_mode_ok(uint64_t mode) {
    if ((mode & ~ (uint64_t)0x7) != 0 || mode == 0 ||
        (mode & UFFD_MODE_MINOR) != 0)
        return UFFD_EINVAL;
    return 0;
}

uint8_t uffd_reg_store_mode(uint64_t mode) {
    uint8_t m = (uint8_t)mode;
    if ((mode & UFFD_MODE_WP) != 0)
        m |= UFFD_WP_ARMED;
    return m;
}

uint8_t uffd_wp_arm(uint8_t mode, int set) {
    if (set)
        return mode | UFFD_WP_ARMED;
    return mode & (uint8_t)~UFFD_WP_ARMED;
}

int uffd_api_negotiate(uint64_t req, uint64_t *out) {
    if ((req & ~UFFD_FEATURES) != 0)
        return UFFD_EINVAL;
    *out = UFFD_FEATURES;
    return 0;
}

uint64_t uffd_wp_pte_set(uint64_t e) {
    if ((e & UFFD_USER) == 0)
        return e;
    return (e & ~UFFD_WRITE) | UFFD_WP;
}

uint64_t uffd_wp_pte_clear(uint64_t e, int writable) {
    if ((e & UFFD_WP) == 0)
        return e;
    uint64_t ne = e & ~UFFD_WP;
    if (writable)
        ne |= UFFD_WRITE;
    return ne;
}

uint64_t uffd_mprot_marker(uint64_t e, int grant_write) {
    if (grant_write)
        return 0;
    return e & UFFD_WP;
}

void uffd_ev_msg(uint8_t kind, uint64_t x, uint64_t y, uint64_t z, uint64_t out[4]) {
    switch (kind) {
    case 1:
        out[0] = UFFD_EV_FORK; out[1] = x; out[2] = 0; out[3] = 0;
        break;
    case 2:
        out[0] = UFFD_EV_UNMAP; out[1] = x; out[2] = y; out[3] = 0;
        break;
    case 3:
        out[0] = UFFD_EV_REMAP; out[1] = x; out[2] = y; out[3] = z;
        break;
    case 4:
        out[0] = UFFD_EV_REMOVE; out[1] = x; out[2] = y; out[3] = 0;
        break;
    default:
        out[0] = UFFD_EV_PAGEFAULT; out[1] = x; out[2] = y; out[3] = z;
        break;
    }
}

uint64_t uffd_ev_addr(uint64_t features, uint64_t addr) {
    if ((features & UFFD_FEAT_EXACT) != 0)
        return addr;
    return addr & ~(uint64_t)0xfff;
}

uint64_t uffd_ev_ptid(uint64_t features, uint64_t pid) {
    if ((features & UFFD_FEAT_THREAD_ID) != 0)
        return pid;
    return 0;
}

int uffd_reg_decide(const UffdRange *tab, int n,
                    const UffdRange *other, int nother,
                    uint64_t start, uint64_t len, uint64_t mode,
                    uint64_t pml4, int *slot) {
    uint64_t end = start + len; /* caller guarantees no wrap */
    int i;
    /* Cross-object rule: another object's range for this mm blocks. */
    for (i = 0; i < nother; i++) {
        uint64_t a = other[i].start, l = other[i].len, p = other[i].pml4;
        if (a != 0 && p == pml4 && start < a + l && a < end)
            return UFFD_EINVAL;
    }
    for (i = 0; i < n; i++) {
        uint64_t a = tab[i].start, l = tab[i].len, p = tab[i].pml4;
        if (a != 0 && start < a + l && a < end) {
            if (p != pml4)
                continue; /* another mm's range: no clash */
            if (start >= a && end <= a + l) {
                *slot = i;
                return 1; /* MERGE */
            }
            return UFFD_EINVAL; /* partial overlap, same mm */
        }
    }
    for (i = 0; i < n; i++) {
        if (tab[i].start == 0) {
            *slot = i;
            return 0; /* INSERT */
        }
    }
    (void)mode;
    return UFFD_ENOMEM;
}

int uffd_trim(UffdRange *tab, int idx, uint64_t start, uint64_t end) {
    uint64_t a = tab[idx].start, l = tab[idx].len, p = tab[idx].pml4;
    uint8_t m = tab[idx].mode;
    uint64_t s, e;
    int free;
    if (a == 0 || start >= a + l || a >= end)
        return 0;
    s = start > a ? start : a;
    e = end < a + l ? end : a + l;
    if (s <= a && e >= a + l) {
        tab[idx].start = 0; tab[idx].len = 0; tab[idx].pml4 = 0; tab[idx].mode = 0;
    } else if (s <= a) {
        tab[idx].start = e; tab[idx].len = a + l - e;
    } else if (e >= a + l) {
        tab[idx].len = s - a;
    } else {
        free = -1;
        for (int i = 0; i < 8; i++) {
            if (tab[i].start == 0) { free = i; break; }
        }
        if (free >= 0) {
            tab[idx].len = s - a;
            tab[free].start = e; tab[free].len = a + l - e;
            tab[free].pml4 = p; tab[free].mode = m;
        } else {
            tab[idx].start = 0; tab[idx].len = 0; tab[idx].pml4 = 0; tab[idx].mode = 0;
        }
    }
    return 1;
}

int uffd_covered(const UffdRange *tab, int n, uint64_t start, uint64_t end, uint64_t mode) {
    uint64_t cur = start;
    while (cur < end) {
        uint64_t adv = cur;
        for (int i = 0; i < n; i++) {
            uint64_t a = tab[i].start, l = tab[i].len;
            uint64_t m = tab[i].mode;
            if (a != 0 && (m & mode) == mode && a <= cur && a + l > adv)
                adv = a + l;
        }
        if (adv == cur)
            return 0;
        cur = adv;
    }
    return 1;
}

int uffd_copy_need(uint64_t mode, uint64_t *need) {
    if ((mode & ~(uint64_t)3) != 0)
        return UFFD_EINVAL;
    *need = UFFD_MODE_MISSING | ((mode & 2) != 0 ? UFFD_MODE_WP : 0);
    return 0;
}

int uffd_cont_mode_ok(uint64_t mode) {
    if ((mode & ~(uint64_t)3) != 0)
        return UFFD_EINVAL;
    return 0;
}

int uffd_fill_decide(int marked, int present, int kind) {
    if (kind == 1) { /* CONTINUE+WP */
        if (marked)
            return 2; /* wake only */
        return 0; /* fill (fresh: zero+mark; present: mark only) */
    }
    /* COPY/ZEROPAGE */
    if (marked)
        return 1; /* skip: EEXIST */
    (void)present;
    return 0;
}

int uffd_move_mode_ok(uint64_t mode) {
    if ((mode & ~(uint64_t)7) != 0)
        return UFFD_EINVAL;
    return 0;
}

int uffd_poison_mode_ok(uint64_t mode) {
    if ((mode & ~(uint64_t)1) != 0)
        return UFFD_EINVAL;
    return 0;
}

int uffd_move_page(int dst_present, int src_present, int allow_holes, int dst_poisoned) {
    if (!src_present) {
        if (!allow_holes)
            return UFFD_ENOENT;
        return 1; /* skip the hole */
    }
    if (dst_poisoned)
        return UFFD_EEXIST;
    if (dst_present)
        return UFFD_EEXIST;
    return 0; /* move it */
}

int uffd_remap_entry(uint64_t a, uint64_t l,
                     uint64_t old_addr, uint64_t old_len,
                     uint64_t dst, uint64_t new_len,
                     uint64_t *ns, uint64_t *nl) {
    uint64_t s, e;
    if (a == 0 || old_addr >= a + l || a >= old_addr + old_len)
        return 1; /* no overlap */
    s = old_addr > a ? old_addr : a;
    e = old_addr + old_len < a + l ? old_addr + old_len : a + l;
    *ns = dst + (s - old_addr);
    if (s == old_addr && e == old_addr + old_len)
        *nl = new_len; /* whole VMA moved: stretch to the grown tail */
    else
        *nl = e - s;
    return 0;
}

int uffd_fault_class(uint64_t mode, uint64_t features,
                     int write, int present, int marked, int armed) {
    int sigbus = (features & UFFD_FEAT_SIGBUS) != 0;
    int async = (features & UFFD_FEAT_WP_ASYNC) != 0;
    int unpop = (features & (UFFD_FEAT_WP_UNPOP | UFFD_FEAT_WP_ASYNC)) != 0;
    /* MISSING wins over WP (a both-ways range reports a plain
     * missing fault until the page exists). */
    if ((mode & UFFD_MODE_MISSING) != 0)
        return sigbus ? 5 : 1;
    if (write && (mode & UFFD_MODE_WP) != 0) {
        if (present && marked)
            return sigbus ? 5 : async ? 4 : 2;
        if (!present && armed && unpop)
            return sigbus ? 5 : async ? 4 : 3;
    }
    return 0;
}

uint64_t uffd_xr(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

uint64_t uffd_mix(uint64_t acc, uint64_t v) {
    acc ^= v + 0x9e3779b97f4a7c15ULL + (acc << 6) + (acc >> 2);
    acc = (acc << 7) | (acc >> 57);
    acc ^= v * 0xbf58476d1ce4e5b9ULL;
    return acc;
}

