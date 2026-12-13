/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/init.h> shim.
 * subsys_initcall() runs the init function at .so load via a
 * constructor — this is what fills the %p hash key (see wrappers.c:
 * get_random_bytes is deterministic, so the key is fixed per load). */
#pragma once
#define __init			__attribute__((__section__(".init.text")))
#define __initdata			__attribute__((__section__(".init.data")))
#define __ro_after_init		__attribute__((__section__(".data..ro_after_init")))
#define __read_mostly			__attribute__((__section__(".data..read_mostly")))
#define __exit
#define early_param(str, fn)		/* harness: boot params are not parsed */
#define __setup_param(str, unique_id, fn, early) /* unused */
#define subsys_initcall(fn) \
	static void __attribute__((constructor)) __subsys_init_##fn(void) \
	{ (void)fn(); }
#define pure_initcall(fn)		subsys_initcall(fn)
