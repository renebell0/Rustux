/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/notifier.h> shim. */
#pragma once
#define NOTIFY_DONE		0x0000
#define NOTIFY_OK		0x0001
#define NOTIFY_STOP_MASK	0x8000
#define NOTIFY_BAD		(NOTIFY_STOP_MASK|0x0002)

struct notifier_block {
	int (*notifier_call)(struct notifier_block *nb,
			     unsigned long action, void *data);
	struct notifier_block *next;
	int priority;
};

int execute_with_initialized_rng(struct notifier_block *nb);
