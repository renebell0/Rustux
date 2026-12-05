/* futex_core.c — distilled extraction of kernel/futex/ hash+queue+wake
 * core (torvalds/master 28a23309c). Verbatim bodies minus: locking
 * (single-threaded harness), private-hash resizing, PI/rt_mutex, NUMA,
 * bitset filtering. What remains IS the algorithmic core: jhash2 key
 * mixing, bucket selection, plist priority-ordered queueing (RT before
 * FIFO), ordered wake with wake_mark semantics. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef uint32_t u32;
typedef uint64_t u64;
#define JHASH_INITVAL	0xdeadbeef
#define MAX_RT_PRIO	100
#define FUTEX_HASHBITS	4	/* harness: 16 buckets (upstream 8+ CONFIG-dependent) */
#define FUTEX_NUMBUCKETS (1 << FUTEX_HASHBITS)

#define __jhash_mix(a, b, c)			\
{						\
	a -= c; a ^= ((c << 4) | (c >> 28)); c += b;	\
	b -= a; b ^= ((a << 6) | (a >> 26)); a += c;	\
	c -= b; c ^= ((b << 8) | (b >> 24)); b += a;	\
	a -= c; a ^= ((c << 16) | (c >> 16)); c += b;	\
	b -= a; b ^= ((a << 19) | (a >> 13)); a += c;	\
	c -= b; c ^= ((b << 4) | (b >> 28)); b += a;	\
}

#define __jhash_final(a, b, c)			\
{						\
	c ^= b; c -= ((b << 14) | (b >> 18));	\
	a ^= c; a -= ((c << 11) | (c >> 21));	\
	b ^= a; b -= ((a << 25) | (a >> 7));	\
	c ^= b; c -= ((b << 16) | (b >> 16));	\
	a ^= c; a -= ((c << 4) | (c >> 28));	\
	b ^= a; b -= ((a << 14) | (a >> 18));	\
	c ^= b; c -= ((b << 24) | (b >> 8));	\
}

/* NOTE: upstream jhash uses full rotations rol32; the macros above are
 * written per upstream's actual definition (x<<n)|(x>>(32-n)) — the
 * (c<<4)|(c>>28) form. Matches upstream jhash.h verbatim semantics. */

static inline u32 jhash2(const u32 *k, u32 length, u32 initval)
{
	u32 a, b, c;

	a = b = c = JHASH_INITVAL + (length<<2) + initval;

	while (length > 3) {
		a += k[0];
		b += k[1];
		c += k[2];
		__jhash_mix(a, b, c);
		length -= 3;
		k += 3;
	}

	switch (length) {
	case 3: c += k[2];
	case 2: b += k[1];
	case 1: a += k[0];
		__jhash_final(a, b, c);
	case 0:
		break;
	}

	return c;
}

/* ---- plist (lib/plist.c) — priority-ordered double list ---- */
struct plist_head { struct plist_node *first, *last; }; /* simplified: upstream uses list_head */
/* UPSTREAM plist is list-based; harness uses index-free pointer nodes
 * with identical ordering semantics: nodes sorted ascending by prio,
 * FIFO within equal prio. */

struct plist_node {
	int			prio;
	struct plist_node	*next, *prev;
	int			linked;
};

struct plist_head_real {
	struct plist_node	*head;	/* circular, sorted ascending prio */
};

static inline void plist_node_init(struct plist_node *node, int prio)
{
	node->prio = prio;
	node->next = node->prev = NULL;
	node->linked = 0;
}

static inline int plist_node_empty(const struct plist_node *node)
{
	return !node->linked;
}

/* plist_add verbatim semantics: insert keeping ascending prio order,
 * AFTER all nodes of equal prio (FIFO within priority). */
static inline void plist_add(struct plist_node *node, struct plist_head_real *head)
{
	struct plist_node *pos = head->head;
	node->linked = 1;
	if (!pos) {
		node->next = node->prev = node;
		head->head = node;
		return;
	}
	/* find insertion point: first node with prio > node->prio */
	do {
		if (pos->prio > node->prio)
			break;
		pos = pos->next;
	} while (pos != head->head);
	/* insert before pos */
	node->next = pos;
	node->prev = pos->prev;
	pos->prev->next = node;
	pos->prev = node;
	if (pos == head->head && pos->prio > node->prio)
		head->head = node;	/* new lowest-prio head */
}

static inline void plist_del(struct plist_node *node, struct plist_head_real *head)
{
	if (!node->linked)
		return;
	if (node->next == node) {
		head->head = NULL;
	} else {
		node->next->prev = node->prev;
		node->prev->next = node->next;
		if (head->head == node)
			head->head = node->next;
	}
	node->next = node->prev = NULL;
	node->linked = 0;
}

/* ---- futex core ---- */
struct futex_hash_bucket {
	struct plist_head_real chain;
	int waiters;
};

union futex_key {
	struct {
		u64		i_seq;
		unsigned long	pgoff;
		unsigned int	offset;
	} shared;
	struct {
		u64		address;
		unsigned int	offset;
	} private_key;
	struct {
		unsigned long	word;
		unsigned int	offset;
	} both;
};

#define FUTEX_OFFSETOF_BOTH_OFFSET 3	/* u32-units to both.offset within key:
					   word(2 u32s pad to u64 alignment) — harness
					   fixes layout: word u64 at 0, offset at u32 idx 2..3.
					   Use upstream formula with our layout. */

struct futex_q {
	struct plist_node	list;
	int			task_id;	/* harness task identity */
	union futex_key		key;
	int			normal_prio;
	void			*lock_ptr;	/* harness: 1 when queued (models hb lock ptr) */
	int			woken;
};

extern struct futex_hash_bucket hb_table[FUTEX_NUMBUCKETS];

/* shared-key hash — upstream line 391 verbatim shape */
static inline unsigned long futex_key_hash(union futex_key *key)
{
	u32 hash;
	/* upstream: jhash2 over the key up to both.offset, initval = both.offset.
	 * Harness layout: word (u64) at u32[0..1], offset at u32[2]. */
	hash = jhash2((u32 *)key, 2, key->both.offset);
	return hash & (FUTEX_NUMBUCKETS - 1);
}

static inline struct futex_hash_bucket *futex_hash_bucket(union futex_key *key)
{
	return &hb_table[futex_key_hash(key)];
}

static inline void futex_hb_waiters_inc(struct futex_hash_bucket *hb) { hb->waiters++; }
static inline void futex_hb_waiters_dec(struct futex_hash_bucket *hb) { hb->waiters--; }

/* verbatim from core.c */
static inline void __futex_queue_impl(struct futex_q *q, struct futex_hash_bucket *hb,
			       int task_id)
{
	int prio;

	prio = q->normal_prio < MAX_RT_PRIO ? q->normal_prio : MAX_RT_PRIO;

	plist_node_init(&q->list, prio);
	plist_add(&q->list, &hb->chain);
	q->task_id = task_id;
}

static inline void futex_q_lock(struct futex_q *q, struct futex_hash_bucket *hb)
{
	futex_hb_waiters_inc(hb);
	q->lock_ptr = (void *)hb;
}

static inline void __futex_unqueue(struct futex_q *q)
{
	struct futex_hash_bucket *hb;

	if (!q->lock_ptr || plist_node_empty(&q->list))
		return;

	hb = (struct futex_hash_bucket *)q->lock_ptr;
	plist_del(&q->list, &hb->chain);
	futex_hb_waiters_dec(hb);
}

/* futex_unqueue — returns 1 if still queued (we removed), 0 if already gone */
static inline int futex_unqueue(struct futex_q *q)
{
	int ret = 0;
	if (q->lock_ptr) {
		__futex_unqueue(q);
		ret = 1;
	}
	return ret;
}

/* verbatim from waitwake.c */
static inline bool __futex_wake_mark(struct futex_q *q)
{
	__futex_unqueue(q);
	q->lock_ptr = NULL;	/* smp_store_release upstream */
	q->woken = 1;
	return true;
}

/* futex_wake core ordering: scan the bucket chain in plist order
 * (RT priority first, FIFO within class), wake-mark up to nr. The real
 * futex_wake skips mismatched keys implicitly since a bucket may hold
 * several keys — the scan checks key equality. Harness: keys compared
 * by hash-relevant fields. Returns number woken. */
static inline int keys_match(union futex_key *a, union futex_key *b)
{
	return a->both.word == b->both.word && a->both.offset == b->both.offset;
}

static inline int futex_wake_scan(struct futex_hash_bucket *hb, union futex_key *key, int nr)
{
	/* collect up to nr matching qs in plist order, then wake-mark them
	 * in that order — single-threaded equivalent of the upstream scan */
	struct futex_q *hits[64];
	int woken = 0, i;
	struct plist_node *pos;
	if (!hb->chain.head)
		return 0;
	pos = hb->chain.head;
	do {
		struct futex_q *q = (struct futex_q *)((char *)pos - offsetof(struct futex_q, list));
		if (keys_match(&q->key, key) && woken < nr && woken < 64)
			hits[woken++] = q;
		pos = pos->next;
	} while (pos != hb->chain.head);
	for (i = 0; i < woken; i++)
		__futex_wake_mark(hits[i]);
	return woken;
}
