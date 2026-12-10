#pragma once
#include <linux/export.h>

/* The module-init blocks in the sha units are compiled out
 * (CONFIG_CRYPTO_FIPS and the *_mod_init_arch hooks are unset), but
 * MODULE_* at file scope and __initconst on the fips-sha.h vectors are
 * unconditional. */
#define MODULE_LICENSE(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_AUTHOR(x)
/* Glue-only (crypto/sha*.c): registration is a no-op in the harness —
 * glue_sha*.c calls the mod_init fns directly and checks the return. */
#define MODULE_ALIAS_CRYPTO(x)
#define MODULE_ALIAS(x)
#define THIS_MODULE ((void *)0)
#define module_init(fn)

#define __init
#define __exit
#define __initconst
#define subsys_initcall(fn)
#define module_exit(fn)
