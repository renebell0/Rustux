#ifndef TIMER_WHEEL_H
#define TIMER_WHEEL_H
/* Harness-visible subset of include/linux/timer.h */
typedef unsigned int u32;
struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
struct timer_list {
	struct hlist_node	entry;
	unsigned long		expires;
	void			(*function)(struct timer_list *);
	u32			flags;
};

static inline int timer_pending(const struct timer_list *timer)
{
	return timer->entry.pprev != NULL;
}
#endif
