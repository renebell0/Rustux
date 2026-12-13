/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/cred.h> shim.
 * Only the credential surface vsprintf.c (v7.4-rc3) uses, for %pK
 * with kptr_restrict==1. The harness is never privileged:
 * has_capability_noaudit() is false, so %pK prints the NULL pointer.
 * in_hardirq()/in_serving_softirq()/in_nmi() are declared here
 * (upstream: linux/hardirq.h) because vsprintf.c reaches them
 * through this header's translation unit. */
#pragma once
#include <linux/types.h>
#include <sys/types.h>

struct task_struct;
struct cred {
	uid_t uid;
	gid_t gid;
	uid_t euid;
	gid_t egid;
};

#define CAP_SYSLOG	34

static inline bool uid_eq(uid_t a, uid_t b) { return a == b; }
static inline bool gid_eq(gid_t a, gid_t b) { return a == b; }

#define current ((struct task_struct *)0)

static inline int in_hardirq(void) { return 0; }
static inline int in_serving_softirq(void) { return 0; }
static inline int in_nmi(void) { return 0; }

const struct cred *current_cred(void);
bool has_capability_noaudit(const struct task_struct *t, int cap);
