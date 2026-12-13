/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/kallsyms.h> shim.
 * CONFIG_KALLSYMS is undefined in the harness, so symbol_string()
 * falls back to special_hex_number() (real upstream behavior for a
 * no-kallsyms build); these declarations only need to exist. */
#pragma once
#define KSYM_SYMBOL_LEN		(4 * 80)
#define KSYM_NAME_LEN			128
int sprint_symbol(char *buffer, unsigned long address);

/* No-kallsyms build: a symbol descriptor is the pointer itself. */
static inline void *dereference_symbol_descriptor(void *ptr)
{
	return ptr;
}
int sprint_symbol_no_offset(char *buffer, unsigned long address);
int sprint_backtrace(char *buffer, unsigned long address);
int sprint_symbol_build_id(char *buffer, unsigned long address);
int sprint_backtrace_build_id(char *buffer, unsigned long address);
