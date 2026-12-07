#ifndef SHIM_LINUX_RCULIST_H
#define SHIM_LINUX_RCULIST_H

#include "list.h"
#include "kernel.h"

/* single-threaded: rcu dereference is a plain load */
#define rcu_dereference(p) READ_ONCE(p)
#define rcu_dereference_raw(p) READ_ONCE(p)
#define rcu_dereference_check(p, c) READ_ONCE(p)

#define rcu_assign_pointer(p, v) WRITE_ONCE((p), (v))
#define list_next_rcu(pos) (pos)->next
#define list_prev_rcu(pos) (pos)->prev

#define list_entry_rcu(ptr, type, member) \
	container_of((typeof(ptr))rcu_dereference_raw(ptr), type, member)

/* rcu list-mutation primitives */
static inline void __list_add_rcu(struct list_head *new,
				  struct list_head *prev, struct list_head *next)
{
	new->next = next;
	new->prev = prev;
	rcu_assign_pointer(list_next_rcu(prev), new);
	rcu_assign_pointer(list_prev_rcu(next), new);
}

static inline void list_add_rcu(struct list_head *new, struct list_head *head)
{
	__list_add_rcu(new, head, head->next);
}

#define list_for_each_entry_rcu(pos, head, member, cond...) \
	for (pos = list_entry_rcu((head)->next, typeof(*pos), member); \
	     &pos->member != (head); \
	     pos = list_entry_rcu(pos->member.next, typeof(*pos), member))

#endif
