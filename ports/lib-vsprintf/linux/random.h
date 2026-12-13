/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/random.h> shim.
 * get_random_bytes() is deterministic in the harness (wrappers.c):
 * it fills from a fixed-seed xorshift stream, so the %p hash key
 * filled at .so load is identical on every run. */
#pragma once
#include <linux/types.h>
#include <linux/notifier.h>

void get_random_bytes(void *buf, size_t nbytes);
int execute_with_initialized_rng(struct notifier_block *nb);
