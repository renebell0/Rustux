/* RCU core model — reference implementation for the Rustux klib port.
 *
 * PROVENANCE: this file is NOT an extraction of kernel/rcu/tree.c.
 * It is an independent, from-spec model of the documented RCU
 * semantics in include/linux/rcupdate.h and Documentation/RCU/: read-side critical sections, rcu_assign_pointer /
 * rcu_dereference publication, call_rcu/kfree_rcu deferred free,
 * synchronize_rcu grace periods, rcu_barrier, get_state_synchronize_rcu /
 * cond_synchronize_rcu.
 *
 * MODEL CONTRACT (single-CPU cooperative; the same collapse other klib
 * ports make — per-CPU reader counters become one nesting counter,
 * atomics become sequential, the callback list becomes a fixed-capacity
 * ring):
 *
 *  - Readers nest: rcu_read_lock() bumps `readers`; rcu_read_unlock()
 *    drops it.  An unbalanced unlock returns -EINVAL and bumps `warn`
 *    (the WARN_ON_ONCE analog).
 *  - rcu_assign_pointer() publishes a value (release-store analog) and
 *    bumps `pub_seq`, so a stale read is digest-visible.
 *    rcu_dereference() outside a read section returns the value but
 *    bumps `warn` (the rcu_dereference_check() lockdep analog);
 *    rcu_access_pointer() is the raw load with no check.
 *  - A grace period (GP) is numbered gp_seq+1 when it starts.  It ends
 *    when every reader that was active at GP start has exited
 *    (gp_blockers drains on unlock — the rcu_report_qs_rdp() analog);
 *    readers that start after the GP started never extend it.
 *  - call_rcu() stamps the callback with the next GP to complete: if
 *    no GP is active, gp_seq+1; if one is active, gp_active+1 — the
 *    rcu_segcblist NEXT-segment rule: a callback queued during a GP
 *    waits for the FOLLOWING GP, never the in-flight one.
 *  - synchronize_rcu() is the pollable single step of upstream's
 *    blocking call: it starts a GP if none is in flight and returns
 *    RCU_GP_DONE once a GP that began at or after the first call in the
 *    sequence has completed, RCU_GP_PENDING while readers block it.
 *    Callers poll it (or wait for the last reader's unlock, which
 *    completes the GP inline, exactly like rcu_read_unlock_special()).
 *  - rcu_barrier() drains GPs until the callback queue is empty.
 *  - The callback queue is fixed at RCU_MAX_CB entries; enqueue past
 *    full returns -ENOMEM.  Upstream grows the list; the fixed cap is
 *    the documented klib contract, like every other fixed-capacity
 *    klib model.
 */
#ifndef RCU_MODEL_H
#define RCU_MODEL_H

#include <stdint.h>

#define RCU_MAX_CB 32
#define RCU_MAX_FIRED 256

#define RCU_GP_DONE 0
#define RCU_GP_PENDING 1

#define RCU_CB_CALL 0
#define RCU_CB_KFREE 1

struct rcu_cb {
	uint32_t id;
	uint64_t arg;
	uint64_t gp; /* GP number whose completion fires this callback */
	uint8_t kind; /* RCU_CB_CALL or RCU_CB_KFREE */
};

struct rcu_state {
	uint64_t gp_seq; /* completed grace periods */
	uint64_t gp_active; /* in-flight GP number, 0 = none */
	uint64_t gp_blockers; /* readers active at GP start still inside */
	uint64_t readers; /* read-side nesting count */
	uint64_t pub_seq; /* publication counter */
	uint64_t ptr; /* published value */
	uint64_t warn; /* sticky WARN count (contract violations) */
	struct rcu_cb cb[RCU_MAX_CB];
	uint32_t cb_head;
	uint32_t cb_tail;
	uint32_t cb_len;
	uint32_t fired_id[RCU_MAX_FIRED];
	uint64_t fired_arg[RCU_MAX_FIRED];
	uint8_t fired_kind[RCU_MAX_FIRED];
	uint32_t fired_n;
};

void rcu_init(struct rcu_state *s);
void rcu_read_lock(struct rcu_state *s);
int rcu_read_unlock(struct rcu_state *s);
void rcu_assign_pointer(struct rcu_state *s, uint64_t v);
uint64_t rcu_dereference(struct rcu_state *s);
uint64_t rcu_access_pointer(struct rcu_state *s);
int rcu_dereference_protected(struct rcu_state *s, int cond, uint64_t *out);
int rcu_call(struct rcu_state *s, uint32_t id, uint64_t arg, uint8_t kind);
int rcu_kfree(struct rcu_state *s, uint32_t obj);
int rcu_synchronize(struct rcu_state *s);
int rcu_barrier(struct rcu_state *s);
uint64_t rcu_get_state(struct rcu_state *s);
int rcu_cond_synchronize(struct rcu_state *s, uint64_t old);
uint32_t rcu_pending(struct rcu_state *s);

#endif /* RCU_MODEL_H */
