/* Host selftest for the RCU core model (rcu.c): explicit assertions for
 * each semantic guarantee, not digests.  Every check prints PASS/FAIL;
 * exit status is the failure count.
 *
 * Build: gcc -O2 -Wall -Wextra -o /tmp/rcu-selftest selftest.c rcu.c
 */
#include <stdio.h>
#include "rcu.h"

static int fails;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } \
} while (0)

int main(void)
{
	struct rcu_state s;
	uint64_t out, s0, s1;
	int i;

	/* S0: call_rcu + synchronize with no readers fires immediately. */
	rcu_init(&s);
	CHECK(rcu_call(&s, 3, 100, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_DONE);
	CHECK(s.fired_n == 1 && s.fired_id[0] == 3 && s.fired_arg[0] == 100);
	CHECK(s.gp_seq == 1 && s.cb_len == 0);

	/* S1: a reader blocks the GP; the last unlock completes it. */
	rcu_init(&s);
	rcu_read_lock(&s);
	CHECK(rcu_call(&s, 1, 10, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_PENDING);
	CHECK(s.fired_n == 0 && s.gp_active == 1);
	CHECK(rcu_read_unlock(&s) == 0);
	CHECK(s.fired_n == 1 && s.fired_id[0] == 1 && s.gp_seq == 1);

	/* S2: nested locks — the GP waits for the last unlock. */
	rcu_init(&s);
	rcu_read_lock(&s);
	rcu_read_lock(&s);
	CHECK(rcu_call(&s, 2, 20, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_PENDING);
	CHECK(rcu_read_unlock(&s) == 0);
	CHECK(s.fired_n == 0 && s.gp_active == 1);
	CHECK(rcu_read_unlock(&s) == 0);
	CHECK(s.fired_n == 1 && s.fired_id[0] == 2);

	/* S3: publication is visible to later derefs; deref outside a
	 * read section still returns the value but warns. */
	rcu_init(&s);
	rcu_assign_pointer(&s, 7);
	rcu_read_lock(&s);
	CHECK(rcu_dereference(&s) == 7);
	rcu_assign_pointer(&s, 9);
	CHECK(rcu_dereference(&s) == 9);
	CHECK(rcu_read_unlock(&s) == 0);
	CHECK(rcu_dereference(&s) == 9);
	CHECK(s.warn == 1);
	CHECK(rcu_access_pointer(&s) == 9 && s.warn == 1);

	/* S4: get_state / cond_synchronize. */
	rcu_init(&s);
	s0 = rcu_get_state(&s);
	CHECK(s0 == 0);
	CHECK(rcu_call(&s, 4, 40, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_DONE);
	CHECK(rcu_cond_synchronize(&s, s0) == 1);
	s1 = rcu_get_state(&s);
	CHECK(s1 == 1 && rcu_cond_synchronize(&s, s1) == 0);

	/* S5: fixed-capacity queue — 32 fit, the 33rd is -ENOMEM; the
	 * barrier drains all 32. */
	rcu_init(&s);
	for (i = 0; i < 32; i++)
		CHECK(rcu_call(&s, (uint32_t)i, (uint64_t)(i * 10), RCU_CB_CALL) == 0);
	CHECK(rcu_call(&s, 99, 990, RCU_CB_CALL) == -12);
	CHECK(rcu_pending(&s) == 32);
	CHECK(rcu_barrier(&s) == RCU_GP_DONE);
	CHECK(s.fired_n == 32 && rcu_pending(&s) == 0);
	for (i = 0; i < 32; i++)
		CHECK(s.fired_id[i] == (uint32_t)i && s.fired_arg[i] == (uint64_t)(i * 10));

	/* S6: unbalanced unlock is -EINVAL and warns once. */
	rcu_init(&s);
	CHECK(rcu_read_unlock(&s) == -22);
	CHECK(s.warn == 1);
	rcu_read_lock(&s);
	CHECK(rcu_read_unlock(&s) == 0);
	CHECK(s.warn == 1);

	/* S7: deref_protected needs the update-side condition. */
	rcu_init(&s);
	CHECK(rcu_dereference_protected(&s, 0, &out) == -1);
	CHECK(s.warn == 1);
	CHECK(rcu_dereference_protected(&s, 1, &out) == 0 && out == 0);
	rcu_assign_pointer(&s, 5);
	CHECK(rcu_dereference_protected(&s, 1, &out) == 0 && out == 5);

	/* S8: callbacks fire FIFO, kfree_rcu interleaved in order. */
	rcu_init(&s);
	CHECK(rcu_call(&s, 5, 50, RCU_CB_CALL) == 0);
	CHECK(rcu_kfree(&s, 7) == 0);
	CHECK(rcu_call(&s, 5, 51, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_DONE);
	CHECK(s.fired_n == 3);
	CHECK(s.fired_id[0] == 5 && s.fired_arg[0] == 50 && s.fired_kind[0] == RCU_CB_CALL);
	CHECK(s.fired_id[1] == 7 && s.fired_arg[1] == 7 && s.fired_kind[1] == RCU_CB_KFREE);
	CHECK(s.fired_id[2] == 5 && s.fired_arg[2] == 51 && s.fired_kind[2] == RCU_CB_CALL);

	/* S9: a callback queued during a GP waits for the FOLLOWING GP. */
	rcu_init(&s);
	rcu_read_lock(&s);
	CHECK(rcu_call(&s, 6, 60, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_PENDING);
	CHECK(rcu_call(&s, 7, 70, RCU_CB_CALL) == 0);
	CHECK(rcu_read_unlock(&s) == 0);
	CHECK(s.fired_n == 1 && s.fired_id[0] == 6);
	CHECK(rcu_pending(&s) == 1);
	CHECK(rcu_synchronize(&s) == RCU_GP_DONE);
	CHECK(s.fired_n == 2 && s.fired_id[1] == 7);

	/* Readers that start after a GP started never extend it. */
	rcu_init(&s);
	rcu_read_lock(&s);
	CHECK(rcu_call(&s, 8, 80, RCU_CB_CALL) == 0);
	CHECK(rcu_synchronize(&s) == RCU_GP_PENDING);
	rcu_read_lock(&s); /* second reader starts mid-GP */
	CHECK(rcu_read_unlock(&s) == 0); /* first reader out: GP ends */
	CHECK(s.fired_n == 1 && s.gp_seq == 1);
	CHECK(rcu_read_unlock(&s) == 0); /* second reader out: no GP left */

	if (fails == 0)
		printf("rcu selftest: PASS (all scenarios)\n");
	else
		printf("rcu selftest: %d FAILURES\n", fails);
	return fails;
}
