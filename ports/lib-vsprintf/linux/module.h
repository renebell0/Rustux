/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/module.h> shim. Only what vsprintf.c
 * (v7.4-rc3) uses: KSYM_SYMBOL_LEN comes from kallsyms.h; this file
 * just needs to exist and export the __init helpers' home. */
#pragma once
#include <linux/init.h>
#include <linux/export.h>
#define MODULE_LICENSE(x)
#define MODULE_AUTHOR(x)
#define MODULE_DESCRIPTION(x)
