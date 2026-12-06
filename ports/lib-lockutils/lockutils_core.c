/* lib/dec_and_lock.c + lib/bucket_locks.c extraction — verbatim logic,
   concurrency collapsed to a single-threaded model. spinlock = u8 flag;
   atomic = i32. irqsave variants collapse (flags pass-through). */
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <limits.h>

#define ENOMEM 12

typedef int32_t atomic_t;
typedef uint8_t spinlock_t;
typedef uint8_t raw_spinlock_t;

/* upstream atomic_add_unless(a, v, u): add v unless a == u (cmpxchg). */
static bool atomic_add_unless(atomic_t *a, int32_t v, int32_t u) {
    if (*a != u) { *a += v; return true; }
    return false;
}
static bool atomic_dec_and_test(atomic_t *a) { return --*a == 0; }
static void spin_lock(spinlock_t *l) { (void)*l; *l = 1; }
static void spin_unlock(spinlock_t *l) { *l = 0; }
static void spin_lock_init(spinlock_t *l) { *l = 0; }
#define raw_spin_lock spin_lock
#define raw_spin_unlock spin_unlock
static void spin_lock_irqsave(spinlock_t *l, unsigned long *f) { *f = 0x246; spin_lock(l); }
static void spin_unlock_irqrestore(spinlock_t *l, unsigned long *f) { spin_unlock(l); }

static int atomic_dec_and_lock(atomic_t *atomic, spinlock_t *lock)
{
	/* Subtract 1 from counter unless that drops it to 0 (ie. it was 1) */
	if (atomic_add_unless(atomic, -1, 1))
		return 0;

	/* Otherwise do it the slow way */
	spin_lock(lock);
	if (atomic_dec_and_test(atomic))
		return 1;
	spin_unlock(lock);
	return 0;
}

static int _atomic_dec_and_lock_irqsave(atomic_t *atomic, spinlock_t *lock,
				 unsigned long *flags)
{
	if (atomic_add_unless(atomic, -1, 1))
		return 0;
	spin_lock_irqsave(lock, flags);
	if (atomic_dec_and_test(atomic))
		return 1;
	spin_unlock_irqrestore(lock, flags);
	return 0;
}

static int atomic_dec_and_raw_lock(atomic_t *atomic, raw_spinlock_t *lock)
{
	if (atomic_add_unless(atomic, -1, 1))
		return 0;
	raw_spin_lock(lock);
	if (atomic_dec_and_test(atomic))
		return 1;
	raw_spin_unlock(lock);
	return 0;
}

static int _atomic_dec_and_raw_lock_irqsave(atomic_t *atomic, raw_spinlock_t *lock,
				     unsigned long *flags)
{
	if (atomic_add_unless(atomic, -1, 1))
		return 0;
	spin_lock_irqsave(lock, flags);
	if (atomic_dec_and_test(atomic))
		return 1;
	spin_unlock_irqrestore(lock, flags);
	return 0;
}

/* bucket_locks: num_possible_cpus modeled by the harness. */
static unsigned int NR_PCPUS = 8;
static void set_nr_pcpus(unsigned int n) { NR_PCPUS = n; }
static spinlock_t *locks_arr;
static unsigned int locks_cap;
static int alloc_fail_pct;
static uint32_t *XR;
static uint32_t xr2(void){ *XR ^= *XR<<13; *XR ^= *XR>>17; *XR ^= *XR<<5; return *XR; }

static int __alloc_bucket_spinlocks(spinlock_t **locks, unsigned int *locks_mask,
			     size_t max_size, unsigned int cpu_mult)
{
	unsigned int i, size;
	unsigned int nr_pcpus = NR_PCPUS;

	if (cpu_mult) {
		nr_pcpus = nr_pcpus < 64 ? nr_pcpus : 64;
		size = nr_pcpus * cpu_mult < max_size ? nr_pcpus * cpu_mult : max_size;
	} else {
		size = max_size;
	}

	if ((int)(xr2() % 100) < alloc_fail_pct)
		return -ENOMEM;

	if (size > locks_cap) { /* kvmalloc model: grow-only arena */
		locks_cap = size;
	}
	*locks = locks_arr;
	for (i = 0; i < size; i++)
		spin_lock_init(&locks_arr[i]); /* resets flag to 0 */

	*locks_mask = size - 1;
	return 0;
}
