/* RCU core model — reference implementation (see rcu.h for the contract).
 *
 * Faithful single-CPU rendering of the kernel/rcu/tree.c grace-period
 * state machine: rcu_gp_init() starts a GP and snapshots the blocking
 * readers, rcu_report_qs_rdp() retires them on unlock, rcu_gp_cleanup()
 * advances gp_seq and invokes the due callbacks in FIFO order.
 */
#include <string.h>
#include "rcu.h"

void rcu_init(struct rcu_state *s)
{
	memset(s, 0, sizeof(*s));
}

void rcu_read_lock(struct rcu_state *s)
{
	s->readers++;
}

static void rcu_gp_complete(struct rcu_state *s)
{
	uint32_t n;
	s->gp_seq = s->gp_active;
	s->gp_active = 0;
	s->gp_blockers = 0;
	/* Callbacks fire FIFO; stamps are non-decreasing in enqueue order,
	 * so everything at the head with gp <= gp_seq is due. */
	while (s->cb_len > 0) {
		struct rcu_cb *c = &s->cb[s->cb_head];
		if (c->gp > s->gp_seq)
			break;
		n = s->fired_n;
		if (n < RCU_MAX_FIRED) {
			s->fired_id[n] = c->id;
			s->fired_arg[n] = c->arg;
			s->fired_kind[n] = c->kind;
			s->fired_n = n + 1;
		}
		s->cb_head = (s->cb_head + 1) % RCU_MAX_CB;
		s->cb_len--;
	}
}

int rcu_read_unlock(struct rcu_state *s)
{
	if (s->readers == 0) {
		s->warn++;
		return -22; /* -EINVAL: unbalanced unlock */
	}
	s->readers--;
	if (s->gp_active != 0 && s->gp_blockers > 0) {
		s->gp_blockers--;
		if (s->gp_blockers == 0)
			rcu_gp_complete(s);
	}
	return 0;
}

void rcu_assign_pointer(struct rcu_state *s, uint64_t v)
{
	s->ptr = v;
	s->pub_seq++;
}

uint64_t rcu_dereference(struct rcu_state *s)
{
	if (s->readers == 0)
		s->warn++;
	return s->ptr;
}

uint64_t rcu_access_pointer(struct rcu_state *s)
{
	return s->ptr;
}

int rcu_dereference_protected(struct rcu_state *s, int cond, uint64_t *out)
{
	if (!cond) {
		s->warn++;
		return -1; /* -EPERM: no update-side protection held */
	}
	*out = s->ptr;
	return 0;
}

int rcu_call(struct rcu_state *s, uint32_t id, uint64_t arg, uint8_t kind)
{
	struct rcu_cb *c;
	uint64_t stamp;
	if (s->cb_len >= RCU_MAX_CB)
		return -12; /* -ENOMEM: fixed-capacity queue full */
	/* NEXT-segment rule: a callback queued during a GP waits for the
	 * following GP (gp_active+1); otherwise the next GP (gp_seq+1). */
	stamp = (s->gp_active != 0) ? s->gp_active + 1 : s->gp_seq + 1;
	c = &s->cb[s->cb_tail];
	c->id = id;
	c->arg = arg;
	c->gp = stamp;
	c->kind = kind;
	s->cb_tail = (s->cb_tail + 1) % RCU_MAX_CB;
	s->cb_len++;
	return 0;
}

int rcu_kfree(struct rcu_state *s, uint32_t obj)
{
	return rcu_call(s, obj, obj, RCU_CB_KFREE);
}

int rcu_synchronize(struct rcu_state *s)
{
	if (s->gp_active != 0) {
		/* A GP is in flight; it started before this call, so the
		 * caller must wait for the NEXT GP.  Poll again after it
		 * completes (the last blocking unlock completes it). */
		if (s->gp_blockers == 0)
			rcu_gp_complete(s);
		else
			return RCU_GP_PENDING;
	}
	s->gp_active = s->gp_seq + 1;
	s->gp_blockers = s->readers;
	if (s->readers == 0) {
		rcu_gp_complete(s);
		return RCU_GP_DONE;
	}
	return RCU_GP_PENDING;
}

int rcu_barrier(struct rcu_state *s)
{
	uint32_t i;
	for (i = 0; i < RCU_MAX_CB + 2; i++) {
		if (s->cb_len == 0)
			return RCU_GP_DONE;
		if (rcu_synchronize(s) == RCU_GP_PENDING)
			return RCU_GP_PENDING;
	}
	return (s->cb_len == 0) ? RCU_GP_DONE : RCU_GP_PENDING;
}

uint64_t rcu_get_state(struct rcu_state *s)
{
	return s->gp_seq;
}

int rcu_cond_synchronize(struct rcu_state *s, uint64_t old)
{
	return ((int64_t)(s->gp_seq - old) > 0) ? 1 : 0;
}

uint32_t rcu_pending(struct rcu_state *s)
{
	return s->cb_len;
}
