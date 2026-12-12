/* uffd_model — pure decision logic of the Rustux userfaultfd modes
 * rung (run-570 + run-623), as a standalone C reference. The kernel
 * code in kernel/src/user.rs mirrors these decisions; this file is
 * the record side of the record → port → diff → gate chain.
 *
 * Anchors: ioctl numbers, struct sizes, feature/mode/event constants
 * are _Static_asserted against <linux/userfaultfd.h> below (the
 * host header — ~/linux-ref does not exist on this machine, so the
 * upstream tree is NOT the reference; the header + the hostprobe
 * constants are). Live kernel behaviour could not be probed here:
 * the container lacks CAP_SYS_PTRACE and /proc/sys is read-only
 * (see hostprobe.c).
 */
#ifndef UFFD_MODEL_H
#define UFFD_MODEL_H

#include <stdint.h>

#ifdef __linux__
#include <sys/ioctl.h> /* _IOWR, needed by <linux/userfaultfd.h> */
#include <linux/userfaultfd.h>
/* ABI anchors — fail the build if the header disagrees. */
_Static_assert(UFFDIO_API == 0xC018AA3F, "UFFDIO_API");
_Static_assert(UFFDIO_REGISTER == 0xC020AA00, "UFFDIO_REGISTER");
_Static_assert(UFFDIO_UNREGISTER == 0x8010AA01, "UFFDIO_UNREGISTER");
_Static_assert(UFFDIO_WAKE == 0x8010AA02, "UFFDIO_WAKE");
_Static_assert(UFFDIO_COPY == 0xC028AA03, "UFFDIO_COPY");
_Static_assert(UFFDIO_ZEROPAGE == 0xC020AA04, "UFFDIO_ZEROPAGE");
_Static_assert(UFFDIO_MOVE == 0xC028AA05, "UFFDIO_MOVE");
_Static_assert(UFFDIO_WRITEPROTECT == 0xC018AA06, "UFFDIO_WRITEPROTECT");
_Static_assert(UFFDIO_CONTINUE == 0xC020AA07, "UFFDIO_CONTINUE");
_Static_assert(UFFDIO_POISON == 0xC020AA08, "UFFDIO_POISON");
_Static_assert(UFFDIO_REGISTER_MODE_MISSING == 1, "MODE_MISSING");
_Static_assert(UFFDIO_REGISTER_MODE_WP == 2, "MODE_WP");
_Static_assert(UFFDIO_REGISTER_MODE_MINOR == 4, "MODE_MINOR");
_Static_assert(UFFD_FEATURE_PAGEFAULT_FLAG_WP == (1 << 0), "FEAT_WP");
_Static_assert(UFFD_FEATURE_EVENT_FORK == (1 << 1), "FEAT_FORK");
_Static_assert(UFFD_FEATURE_EVENT_REMAP == (1 << 2), "FEAT_REMAP");
_Static_assert(UFFD_FEATURE_EVENT_REMOVE == (1 << 3), "FEAT_REMOVE");
_Static_assert(UFFD_FEATURE_EVENT_UNMAP == (1 << 6), "FEAT_UNMAP");
_Static_assert(UFFD_FEATURE_SIGBUS == (1 << 7), "FEAT_SIGBUS");
_Static_assert(UFFD_FEATURE_THREAD_ID == (1 << 8), "FEAT_THREAD_ID");
_Static_assert(UFFD_FEATURE_EXACT_ADDRESS == (1 << 11), "FEAT_EXACT");
_Static_assert(UFFD_FEATURE_WP_UNPOPULATED == (1 << 13), "FEAT_WP_UNPOP");
_Static_assert(UFFD_FEATURE_POISON == (1 << 14), "FEAT_POISON");
_Static_assert(UFFD_FEATURE_WP_ASYNC == (1 << 15), "FEAT_WP_ASYNC");
_Static_assert(UFFD_FEATURE_MOVE == (1 << 16), "FEAT_MOVE");
_Static_assert(UFFD_EVENT_PAGEFAULT == 0x12, "EV_PAGEFAULT");
_Static_assert(UFFD_EVENT_FORK == 0x13, "EV_FORK");
_Static_assert(UFFD_EVENT_REMAP == 0x14, "EV_REMAP");
_Static_assert(UFFD_EVENT_REMOVE == 0x15, "EV_REMOVE");
_Static_assert(UFFD_EVENT_UNMAP == 0x16, "EV_UNMAP");
_Static_assert(UFFD_PAGEFAULT_FLAG_WRITE == (1 << 0), "PF_WRITE");
_Static_assert(UFFD_PAGEFAULT_FLAG_WP == (1 << 1), "PF_WP");
_Static_assert(UFFDIO_COPY_MODE_DONTWAKE == 1, "COPY_DONTWAKE");
_Static_assert(UFFDIO_COPY_MODE_WP == 2, "COPY_WP");
_Static_assert(UFFDIO_WRITEPROTECT_MODE_WP == 1, "WP_SET");
_Static_assert(UFFDIO_WRITEPROTECT_MODE_DONTWAKE == 2, "WP_DONTWAKE");
_Static_assert(UFFDIO_CONTINUE_MODE_DONTWAKE == 1, "CONT_DONTWAKE");
_Static_assert(UFFDIO_CONTINUE_MODE_WP == 2, "CONT_WP");
_Static_assert(UFFDIO_MOVE_MODE_DONTWAKE == 1, "MOVE_DONTWAKE");
_Static_assert(UFFDIO_MOVE_MODE_ALLOW_SRC_HOLES == 2, "MOVE_ALLOW_HOLES");
_Static_assert(UFFDIO_POISON_MODE_DONTWAKE == 1, "POISON_DONTWAKE");
_Static_assert(sizeof(struct uffd_msg) == 32, "msg size");
_Static_assert(sizeof(struct uffdio_api) == 24, "api size");
_Static_assert(sizeof(struct uffdio_register) == 32, "reg size");
_Static_assert(sizeof(struct uffdio_copy) == 40, "copy size");
_Static_assert(sizeof(struct uffdio_zeropage) == 32, "zp size");
_Static_assert(sizeof(struct uffdio_move) == 40, "move size");
_Static_assert(sizeof(struct uffdio_writeprotect) == 24, "wp size");
_Static_assert(sizeof(struct uffdio_continue) == 32, "cont size");
_Static_assert(sizeof(struct uffdio_poison) == 32, "poison size");
#endif

/* PTE bits (x86-64, Rustux user.rs consts). */
#define UFFD_PRESENT ((uint64_t)1)
#define UFFD_WRITE   ((uint64_t)2)
#define UFFD_USER    ((uint64_t)4)
#define UFFD_WP      ((uint64_t)1 << 10)
#define UFFD_PHYS_MASK ((uint64_t)0x000ffffffffff000ULL)

/* Register modes, API features, events (uapi values). */
#define UFFD_MODE_MISSING ((uint64_t)1)
#define UFFD_MODE_WP      ((uint64_t)2)
#define UFFD_MODE_MINOR   ((uint64_t)4)
/* Internal range-mode bit (never exposed to userspace): the WP
 * protection is ARMED for unpopulated pages. */
#define UFFD_WP_ARMED     ((uint8_t)0x08)
#define UFFD_FEAT_WP        ((uint64_t)1 << 0)
#define UFFD_FEAT_FORK      ((uint64_t)1 << 1)
#define UFFD_FEAT_REMAP     ((uint64_t)1 << 2)
#define UFFD_FEAT_REMOVE    ((uint64_t)1 << 3)
#define UFFD_FEAT_UNMAP     ((uint64_t)1 << 6)
#define UFFD_FEAT_SIGBUS    ((uint64_t)1 << 7)
#define UFFD_FEAT_THREAD_ID ((uint64_t)1 << 8)
#define UFFD_FEAT_EXACT     ((uint64_t)1 << 11)
#define UFFD_FEAT_WP_UNPOP  ((uint64_t)1 << 13)
#define UFFD_FEAT_POISON    ((uint64_t)1 << 14)
#define UFFD_FEAT_WP_ASYNC  ((uint64_t)1 << 15)
#define UFFD_FEAT_MOVE      ((uint64_t)1 << 16)
#define UFFD_FEATURES     (UFFD_FEAT_WP | UFFD_FEAT_FORK | UFFD_FEAT_REMAP | \
                           UFFD_FEAT_REMOVE | UFFD_FEAT_UNMAP | UFFD_FEAT_SIGBUS | \
                           UFFD_FEAT_THREAD_ID | UFFD_FEAT_EXACT | UFFD_FEAT_WP_UNPOP | \
                           UFFD_FEAT_POISON | UFFD_FEAT_WP_ASYNC | UFFD_FEAT_MOVE)
#define UFFD_EV_PAGEFAULT ((uint8_t)0x12)
#define UFFD_EV_FORK      ((uint8_t)0x13)
#define UFFD_EV_REMAP     ((uint8_t)0x14)
#define UFFD_EV_REMOVE    ((uint8_t)0x15)
#define UFFD_EV_UNMAP     ((uint8_t)0x16)
#define UFFD_PF_WRITE     ((uint64_t)1)
#define UFFD_PF_WP        ((uint64_t)2)
#define UFFD_IOCTLS_API   (((uint64_t)1 << 0) | ((uint64_t)1 << 1) | ((uint64_t)1 << 63))
#define UFFD_IOCTLS_RANGE (((uint64_t)1 << 2) | ((uint64_t)1 << 3) | ((uint64_t)1 << 4) | ((uint64_t)1 << 5) | ((uint64_t)1 << 6) | ((uint64_t)1 << 7) | ((uint64_t)1 << 8))

#define UFFD_EINVAL (-22)
#define UFFD_ENOMEM (-12)
#define UFFD_EAGAIN (-11)
#define UFFD_EEXIST (-17)
#define UFFD_ENOENT (-2)
#define UFFD_ESRCH (-3)

typedef struct {
    uint64_t start, len, pml4;
    uint8_t mode;
} UffdRange;

/* REGISTER mode validation: mask 0x7, nonzero, no MINOR. */
int uffd_mode_ok(uint64_t mode);
/* Stored range mode for a REGISTER: WP registrations arm the
 * WP_UNPOPULATED protection on the range. */
uint8_t uffd_reg_store_mode(uint64_t mode);
/* WRITEPROTECT set/clear flips the ARMED bit with the protection. */
uint8_t uffd_wp_arm(uint8_t mode, int set);
/* API feature negotiation: req must be a subset of UFFD_FEATURES;
 * *out gets the full supported set. */
int uffd_api_negotiate(uint64_t req, uint64_t *out);
/* WRITEPROTECT-set on one leaf: clear WRITE, set the marker (only
 * on user leaves; absent/supervisor leaves are untouched). */
uint64_t uffd_wp_pte_set(uint64_t e);
/* WRITEPROTECT-clear on one leaf: drop the marker, restore WRITE
 * iff the VMA is writable. */
uint64_t uffd_wp_pte_clear(uint64_t e, int writable);
/* Marker surviving mprotect: dropped when the new leaf grants
 * WRITE, preserved otherwise. */
uint64_t uffd_mprot_marker(uint64_t e, int grant_write);
/* The 32-byte uffd_msg for one ring entry (4 u64 words). kind 3 =
 * remap (x=from, y=to, z=len), kind 4 = remove (x=start, y=end),
 * pagefault z = ptid. */
void uffd_ev_msg(uint8_t kind, uint64_t x, uint64_t y, uint64_t z, uint64_t out[4]);
/* Fault address as the monitor sees it: EXACT_ADDRESS reports the
 * unmasked address, otherwise the page base. */
uint64_t uffd_ev_addr(uint64_t features, uint64_t addr);
/* Pagefault ptid word: the faulting pid with THREAD_ID, else 0. */
uint64_t uffd_ev_ptid(uint64_t features, uint64_t pid);
/* REGISTER decision on one object's table (+ a second table for
 * the cross-object VMA rule). Returns 0 = INSERT at *slot,
 * 1 = MERGE into *slot, UFFD_EINVAL, UFFD_ENOMEM. */
int uffd_reg_decide(const UffdRange *tab, int n,
                    const UffdRange *other, int nother,
                    uint64_t start, uint64_t len, uint64_t mode,
                    uint64_t pml4, int *slot);
/* Trim [start,end) out of tab[idx]; 1 when the entry changed. */
int uffd_trim(UffdRange *tab, int idx, uint64_t start, uint64_t end);
/* Is [start,end) wholly covered by tab entries carrying every bit
 * of mode? (mode 0 = any registered entry.) */
int uffd_covered(const UffdRange *tab, int n, uint64_t start, uint64_t end, uint64_t mode);
/* COPY mode bits -> needed register-mode bits, or UFFD_EINVAL. */
int uffd_copy_need(uint64_t mode, uint64_t *need);
/* CONTINUE mode validation: only DONTWAKE|WP. */
int uffd_cont_mode_ok(uint64_t mode);
/* Fill decision for one blocked faulter: kind 0 = COPY/ZEROPAGE,
 * 1 = CONTINUE+WP. Returns 0 = fill, 1 = skip (EEXIST),
 * 2 = wake only (no fill). */
int uffd_fill_decide(int marked, int present, int kind);
/* MOVE mode validation: only DONTWAKE|ALLOW_SRC_HOLES. */
int uffd_move_mode_ok(uint64_t mode);
/* POISON mode validation: only DONTWAKE. */
int uffd_poison_mode_ok(uint64_t mode);
/* One MOVE page: 0 = move it, 1 = skip a hole (ALLOW_SRC_HOLES),
 * UFFD_ENOENT (hole, no flag), UFFD_EEXIST (dst mapped or
 * poisoned). The src-hole check runs first, like the kernel. */
int uffd_move_page(int dst_present, int src_present, int allow_holes, int dst_poisoned);
/* Relocate one registration entry across a mremap move: 0 =
 * moved, *ns and *nl = the moved intersection's new start/len
 * (whole-VMA moves stretch to new_len); 1 = no overlap. */
int uffd_remap_entry(uint64_t a, uint64_t l,
                     uint64_t old_addr, uint64_t old_len,
                     uint64_t dst, uint64_t new_len,
                     uint64_t *ns, uint64_t *nl);
/* Fault classification for one (range mode, features) pair:
 * 0 = no uffd fault, 1 = missing (park), 2 = WP present (park),
 * 3 = WP unpopulated (park), 4 = WP async (resolve in place),
 * 5 = SIGBUS (no event). MISSING wins over WP; SIGBUS wins over
 * parking. */
int uffd_fault_class(uint64_t mode, uint64_t features,
                     int write, int present, int marked, int armed);

/* Scenario harness: deterministic xorshift PRNG + digest mixer,
 * shared verbatim with the Rust port. */
uint64_t uffd_xr(uint64_t *s);
uint64_t uffd_mix(uint64_t acc, uint64_t v);
/* One recorded case: sel picks the scenario, spare salts the PRNG. */
uint64_t wrap_uffd(int64_t sel, int64_t spare);

#endif
