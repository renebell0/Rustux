/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/property.h> shim.
 * The fwnode shape is the harness's own model: a node carries a
 * name, a name prefix and a parent link, and the wrappers.c
 * callbacks walk that chain deterministically. The string assembly
 * in fwnode_full_name_string() / fwnode_string() is the code under
 * test; the OF/ACPI backends that would fill these fields in a real
 * kernel are out of scope. */
#pragma once
#include <linux/types.h>

struct fwnode_handle {
	const char *name;
	const char *prefix;
	struct fwnode_handle *parent;
};

int fwnode_count_parents(const struct fwnode_handle *fwnode);
struct fwnode_handle *fwnode_get_nth_parent(struct fwnode_handle *fwnode,
					    unsigned int depth);
const char *fwnode_get_name(const struct fwnode_handle *fwnode);
const char *fwnode_get_name_prefix(const struct fwnode_handle *fwnode);
void fwnode_handle_put(struct fwnode_handle *fwnode);
