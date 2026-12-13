/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/of.h> shim.
 * CONFIG_OF is undefined in the harness, so device_node_string()
 * returns "(%pOF?)" before touching a node (real upstream behavior
 * for a no-OF build); the declarations below only need to exist so
 * the unreachable branches compile. */
#pragma once
#include <linux/types.h>
#include <linux/property.h>

struct device_node {
	const char *name;
	const char *type;
	unsigned int phandle;
	const char *full_name;
};

struct property {
	char *name;
	int length;
	void *value;
	struct property *next;
};

#define OF_DYNAMIC		0x0001
#define OF_DETACHED		0x0002
#define OF_POPULATED		0x0004
#define OF_POPULATED_BUS	0x0008

bool of_node_check_flag(const struct device_node *n, unsigned long flag);
int of_property_read_string(const struct device_node *np,
			    const char *propname, const char **out_string);
struct property *of_find_property(const struct device_node *np,
				  const char *name, int *lenp);
const char *of_prop_next_string(struct property *prop, const char *cur);

static inline struct fwnode_handle *of_fwnode_handle(struct device_node *node)
{
	return (struct fwnode_handle *)node;
}

#define of_property_for_each_string(np, propname, prop, p) \
	for ((prop) = of_find_property((np), (propname), NULL), \
	     (p) = of_prop_next_string((prop), NULL); \
	     (p); (p) = of_prop_next_string((prop), (p)))
