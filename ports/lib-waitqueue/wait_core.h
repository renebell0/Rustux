#ifndef WAIT_CORE_H
#define WAIT_CORE_H
struct list_head { struct list_head *next, *prev; };
struct wait_queue_entry;
typedef int (*wait_queue_func_t)(struct wait_queue_entry *, unsigned, int, void *);
typedef struct wait_queue_entry {
	unsigned int	flags;
	int		tag;		/* harness: handle id + task state model */
	int		state;		/* harness: simplified task state bits */
	wait_queue_func_t func;
	struct list_head entry;
} wait_queue_entry_t;
struct wait_queue_head { struct list_head head; };
int default_wake_function(struct wait_queue_entry *, unsigned, int, void *);
#endif
