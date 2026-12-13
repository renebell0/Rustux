/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: mm/internal.h shim (upstream path
 * "../mm/internal.h" from lib/vsprintf.c).
 *
 * Only the trace_print_flags surface vsprintf.c (v7.4-rc3) uses for
 * %pG. THE FLAG TABLES ARE PLACEHOLDERS: pageflag_names /
 * gfpflag_names / vmaflag_names are empty ({0, NULL}) and
 * PAGEFLAGS_MASK plus every field width is 0, so format_flags()
 * prints just the number and format_page_flags() prints just
 * "0x...()" — the code paths are exercised and C/Rust agree, but
 * the symbolic names are a documented follow-up
 * (gen-flag-tables.py: expand __def_*_names from
 * include/trace/events/mmflags.h against the upstream PG_* /
 * ___GFP_*_BIT / VM_* enums). The corpus covers %pG only in this
 * placeholder form until then. */
#pragma once
#include <linux/types.h>

struct trace_print_flags {
	unsigned long mask;
	const char *name;
};

extern const struct trace_print_flags pageflag_names[];
extern const struct trace_print_flags gfpflag_names[];
extern const struct trace_print_flags vmaflag_names[];

#define PAGEFLAGS_MASK	0UL

#define SECTIONS_WIDTH		0
#define SECTIONS_PGSHIFT	0
#define SECTIONS_MASK		0
#define NODES_WIDTH		0
#define NODES_PGSHIFT		0
#define NODES_MASK		0
#define ZONES_WIDTH		0
#define ZONES_PGSHIFT		0
#define ZONES_MASK		0
#define LAST_CPUPID_WIDTH	0
#define LAST_CPUPID_PGSHIFT	0
#define LAST_CPUPID_MASK	0
#define KASAN_TAG_WIDTH	0
#define KASAN_TAG_PGSHIFT	0
#define KASAN_TAG_MASK		0
