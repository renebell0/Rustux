#ifndef _SHIM_KERNEL_H
#define _SHIM_KERNEL_H
#include "types.h"
#include <stdio.h>
#include <stdlib.h>
#define EXPORT_SYMBOL(x)
#define EXPORT_SYMBOL_GPL(x)
#define pr_warn_ratelimited(...) do { } while (0)
#define net_warn_ratelimited(...) do { } while (0)
#define pr_warn(...) do { } while (0)
#define pr_err(...) do { } while (0)
#define pr_info(...) do { } while (0)
#define pr_notice(...) do { } while (0)
#define pr_debug(...) do { } while (0)
#define pr_devel(...) do { } while (0)
#define pr_emerg(...) do { } while (0)
#define pr_crit(...) do { } while (0)
#define pr_alert(...) do { } while (0)
#define BUG_ON(x) do { if (x) { fprintf(stderr, "BUG_ON %s:%d\n", __FILE__, __LINE__); abort(); } } while (0)
#define WARN_ON_ONCE(x) ((x) ? 1 : 0)
#define WARN_ON(x) ((x) ? 1 : 0)
#define BUG() BUG_ON(1)
#define might_sleep() do { } while (0)
#define might_fault() do { } while (0)
#define cond_resched() 0
#define array_index_nospec(index, size) \
({ \
	typeof(index) _i = (index); \
	typeof(size) _s = (size); \
	_i < _s ? _i : 0; \
})
static inline void *kmalloc(size_t size, gfp_t flags) { (void)flags; return malloc(size ? size : 1); }
static inline void kfree(const void *p) { free((void *)p); }
static inline void *kzalloc(size_t size, gfp_t flags) { (void)flags; return calloc(1, size ? size : 1); }
static inline void *kmalloc_array(size_t n, size_t size, gfp_t flags) { (void)flags; return malloc(n * size); }
static inline void *kcalloc(size_t n, size_t size, gfp_t flags) { (void)flags; return calloc(n ? n : 1, size ? size : 1); }
struct cred;
#define current ((struct task_struct_shim *)0)
struct task_struct_shim { char comm[16]; };
#define do_trace_netlink_extack(msg) do { } while (0)
#define NETLINK_MAX_COOKIE_LEN 20
#define NETLINK_MAX_FMTMSG_LEN 256
#endif
