/* Scalar wrappers around the bitmap allocator glue (bitmap_alloc.c), so
 * the standard scalar bridge can drive it.
 *
 * What is observable here — and what is NOT:
 *   - The ported logic is the glue: BITS_TO_LONGS(nbits) word count in
 *     unsigned-int arithmetic, __GFP_ZERO propagation (zalloc zeroes,
 *     alloc does not promise it), kmalloc_array overflow -> NULL, the
 *     node argument ignored on UMA, devm register-or-free-on-failure,
 *     and devm release running every registered action.
 *   - malloc/free themselves are the harness's (linux/slab.h over libc
 *     malloc, same as ports/lib-bitmap); the in-kernel kmalloc is
 *     kernel/src/kalloc.rs, already verified separately. The wrappers
 *     therefore verify sizes, zeroing, writability and action-table
 *     state — never raw pointer values, which are not reproducible.
 *   - Model bound (both sides, documented): kmalloc_array returns NULL
 *     above MODEL_MAX_BYTES (1 MiB). Host malloc would otherwise
 *     overcommit multi-hundred-MB requests and calloc would touch them;
 *     upstream's behaviour at those sizes is "NULL on OOM", which the
 *     cap models deterministically. Normal cases are far below it
 *     (nbits <= 512 -> <= 64 bytes).
 *   - Wrappers are self-contained: every wrapper that allocates also
 *     frees (or releases all devm actions) before returning, so each
 *     recorded case is independent of call order and of prior cases.
 *   - nbits_of(v) = |v| % 513 (0..512: hits every word residue incl. 0),
 *     same convention as ports/lib-bitmap. The *_edge wrappers take the
 *     raw value truncated to `unsigned int`, exactly like the C
 *     parameter, so UINT_MAX / negatives / 2^32 boundaries are covered.
 *     (BITS_TO_LONGS(UINT_MAX) is 67108864 words — 512 MiB — because
 *     BITS_PER_TYPE is size_t and the division runs in 64-bit; there is
 *     no wrap to 0. Those requests return NULL via the model cap.)
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <linux/types.h>
#include <linux/bitops.h>
#include <linux/bitmap.h>
#include <linux/device.h>
#include <linux/slab.h>

/* Backing state for the devm shim (declared extern in linux/device.h). */
struct devm_action __harness_devm_actions[DEVM_MAX_ACTIONS];
int __harness_devm_nactions;

static struct device hdev;

static uint64_t rng_state;
static uint64_t xs64(void)
{
	uint64_t x = rng_state;
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	rng_state = x;
	return x * 2685821657736338717ULL;
}

static uint64_t iabs(int64_t v)
{
	return v < 0 ? 0ULL - (uint64_t)v : (uint64_t)v;
}

static unsigned int nbits_of(int64_t v) { return (unsigned)(iabs(v) % 513); }

/* Write a deterministic pattern over `nw` words, verify it reads back.
 * Returns 1 when every word holds the pattern (or nw == 0). */
static int poke(unsigned long *p, unsigned int nw, uint64_t seed)
{
	unsigned int i;
	rng_state = seed | 1;
	for (i = 0; i < nw; i++)
		p[i] = xs64();
	rng_state = seed | 1;
	for (i = 0; i < nw; i++)
		if (p[i] != xs64())
			return 0;
	return 1;
}

static int all_zero(const unsigned long *p, unsigned int nw)
{
	unsigned int i;
	for (i = 0; i < nw; i++)
		if (p[i] != 0)
			return 0;
	return 1;
}

/* Run every registered devm action in reverse registration order
 * (upstream devm release order) and empty the table. */
static int devm_release_all(void)
{
	int freed = 0;
	while (__harness_devm_nactions > 0) {
		struct devm_action a;
		__harness_devm_nactions--;
		a = __harness_devm_actions[__harness_devm_nactions];
		a.fn(a.data);
		freed++;
	}
	return freed;
}

/* Digest: [0]=ok [1..32]=nwords [33]=poke_ok. */
static uint64_t alloc_digest(int ok, unsigned int nw, int poke_ok)
{
	return (uint64_t)(ok != 0) | ((uint64_t)nw << 1) |
		((uint64_t)(poke_ok != 0) << 33);
}

uint64_t wrap_bitmap_alloc(int64_t a, uint64_t flags)
{
	unsigned int n = nbits_of(a), nw = BITS_TO_LONGS(n);
	unsigned long *p = bitmap_alloc(n, (gfp_t)flags);
	int ok = p != NULL, pk = 0;
	if (ok) {
		pk = poke(p, nw, (uint64_t)a);
		bitmap_free(p);
	}
	return alloc_digest(ok, nw, pk);
}

uint64_t wrap_bitmap_zalloc(int64_t a, uint64_t flags)
{
	unsigned int n = nbits_of(a), nw = BITS_TO_LONGS(n);
	unsigned long *p = bitmap_zalloc(n, (gfp_t)flags);
	int ok = p != NULL, pk = 0, az = 0;
	if (ok) {
		az = all_zero(p, nw);
		pk = poke(p, nw, (uint64_t)a);
		bitmap_free(p);
	}
	return alloc_digest(ok, nw, pk) | ((uint64_t)az << 34);
}

uint64_t wrap_bitmap_alloc_node(int64_t a, uint64_t flags, int64_t node)
{
	unsigned int n = nbits_of(a), nw = BITS_TO_LONGS(n);
	unsigned long *p = bitmap_alloc_node(n, (gfp_t)flags, (int)node);
	int ok = p != NULL, pk = 0;
	if (ok) {
		pk = poke(p, nw, (uint64_t)a);
		bitmap_free(p);
	}
	/* node is deliberately absent from the digest: on UMA any node
	 * must behave exactly like the node-less call. */
	return alloc_digest(ok, nw, pk);
}

uint64_t wrap_bitmap_zalloc_node(int64_t a, uint64_t flags, int64_t node)
{
	unsigned int n = nbits_of(a), nw = BITS_TO_LONGS(n);
	unsigned long *p = bitmap_zalloc_node(n, (gfp_t)flags, (int)node);
	int ok = p != NULL, pk = 0, az = 0;
	if (ok) {
		az = all_zero(p, nw);
		pk = poke(p, nw, (uint64_t)a);
		bitmap_free(p);
	}
	return alloc_digest(ok, nw, pk) | ((uint64_t)az << 34);
}

uint64_t wrap_bitmap_free_null(int64_t seed)
{
	(void)seed;
	bitmap_free(NULL);
	return 1;
}

/* Alloc k bitmaps, free them forward or backward by seed parity, then
 * prove the allocator still hands out a fresh bitmap afterwards.
 * Digest: [0]=all_ok [1..8]=k [9]=probe_ok. */
uint64_t wrap_bitmap_free_seq(int64_t seed)
{
	unsigned int k = 1 + (unsigned)(iabs(seed) % 8), i;
	unsigned long *slots[8];
	int all_ok = 1, probe_ok = 0;
	for (i = 0; i < k; i++) {
		unsigned int n = nbits_of(seed + (int64_t)(i * 37));
		slots[i] = bitmap_alloc(n, GFP_KERNEL);
		if (!slots[i])
			all_ok = 0;
	}
	if (iabs(seed) & 1) {
		while (i-- > 0)
			bitmap_free(slots[i]);
	} else {
		for (i = 0; i < k; i++)
			bitmap_free(slots[i]);
	}
	{
		unsigned long *p = bitmap_alloc(128, GFP_KERNEL);
		if (p) {
			probe_ok = poke(p, BITS_TO_LONGS(128), (uint64_t)seed);
			bitmap_free(p);
		}
	}
	return (uint64_t)all_ok | ((uint64_t)k << 1) |
		((uint64_t)probe_ok << 9);
}

/* Digest: [0]=ok [1..32]=nwords [33]=nactions==1 [34]=nactions==0 after
 * release. */
uint64_t wrap_devm_bitmap_alloc(int64_t a, uint64_t flags)
{
	unsigned int n = nbits_of(a), nw = BITS_TO_LONGS(n);
	unsigned long *p;
	int ok, na1, na0;
	devm_release_all();
	p = devm_bitmap_alloc(&hdev, n, (gfp_t)flags);
	ok = p != NULL;
	na1 = __harness_devm_nactions;
	devm_release_all();
	na0 = __harness_devm_nactions;
	return (uint64_t)(ok != 0) | ((uint64_t)nw << 1) |
		((uint64_t)(na1 == 1) << 33) | ((uint64_t)(na0 == 0) << 34);
}

uint64_t wrap_devm_bitmap_zalloc(int64_t a, uint64_t flags)
{
	unsigned int n = nbits_of(a), nw = BITS_TO_LONGS(n);
	unsigned long *p;
	int ok, na1, na0, az = 0;
	devm_release_all();
	p = devm_bitmap_zalloc(&hdev, n, (gfp_t)flags);
	ok = p != NULL;
	if (ok)
		az = all_zero(p, nw);
	na1 = __harness_devm_nactions;
	devm_release_all();
	na0 = __harness_devm_nactions;
	return (uint64_t)(ok != 0) | ((uint64_t)nw << 1) |
		((uint64_t)(na1 == 1) << 33) | ((uint64_t)(na0 == 0) << 34) |
		((uint64_t)az << 35);
}

/* Fill the 64-entry devm table, then one more devm alloc must fail:
 * devm_add_action_or_reset runs the action (freeing the bitmap) and
 * returns -ENOMEM, so devm_bitmap_alloc returns NULL and the table
 * stays at 64. Digest: [0]=filled==64 [1]=last==NULL
 * [2]=nactions==64 [3]=nactions==0 after release. */
uint64_t wrap_devm_overflow(int64_t a, uint64_t flags)
{
	unsigned int n = nbits_of(a);
	unsigned long *p;
	int i, filled = 0, last_null, na64, na0;
	devm_release_all();
	for (i = 0; i < DEVM_MAX_ACTIONS; i++) {
		p = devm_bitmap_alloc(&hdev, 1, GFP_KERNEL);
		if (p)
			filled++;
	}
	p = devm_bitmap_alloc(&hdev, n, (gfp_t)flags);
	last_null = p == NULL;
	na64 = __harness_devm_nactions;
	devm_release_all();
	na0 = __harness_devm_nactions;
	return (uint64_t)(filled == DEVM_MAX_ACTIONS) |
		((uint64_t)last_null << 1) | ((uint64_t)(na64 == 64) << 2) |
		((uint64_t)(na0 == 0) << 3);
}

/* Raw-nbits edge cases: the value is truncated to `unsigned int`
 * exactly like the C parameter, so 2^32-1 / -1 / 2^32 exercise the
 * BITS_TO_LONGS wrap (UINT_MAX -> 0 words -> zero-length alloc) and
 * the model cap (huge-but-not-wrapping -> NULL).
 * Digest: [0]=ok [1..32]=nwords [33]=poke_ok. */
uint64_t wrap_bitmap_alloc_edge(int64_t nbits_raw, uint64_t flags)
{
	unsigned int n = (unsigned int)nbits_raw, nw = BITS_TO_LONGS(n);
	unsigned long *p = bitmap_alloc(n, (gfp_t)flags);
	int ok = p != NULL, pk = 0;
	if (ok) {
		pk = poke(p, nw, (uint64_t)nbits_raw);
		bitmap_free(p);
	}
	return alloc_digest(ok, nw, pk);
}

uint64_t wrap_bitmap_zalloc_edge(int64_t nbits_raw, uint64_t flags)
{
	unsigned int n = (unsigned int)nbits_raw, nw = BITS_TO_LONGS(n);
	unsigned long *p = bitmap_zalloc(n, (gfp_t)flags);
	int ok = p != NULL, pk = 0, az = 0;
	if (ok) {
		az = all_zero(p, nw);
		pk = poke(p, nw, (uint64_t)nbits_raw);
		bitmap_free(p);
	}
	return alloc_digest(ok, nw, pk) | ((uint64_t)az << 34);
}
