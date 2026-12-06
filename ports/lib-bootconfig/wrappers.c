#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <errno.h>
#include <stdint.h>


#ifndef ENODEV
#define ENODEV 19
#endif
#ifndef EBUSY
#define EBUSY 16
#endif
#ifndef ERANGE
#define ERANGE 34
#endif
#ifndef ENOMEM
#define ENOMEM 12
#endif
#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef ENOENT
#define ENOENT 2
#endif

#define WARN_ON(c) (c)
#define unlikely(x) (x)
#define __init
#define __initdata
#define __visible
#define fallthrough do{}while(0)
#define BOOTCONFIG_ALIGN 8
#define XBC_DATA_MAX (XBC_VALUE - 1)

struct xbc_node {
	uint16_t next;
	uint16_t child;
	uint16_t parent;
	uint16_t data;
} __attribute__ ((__packed__));

#define XBC_KEY		0
#define XBC_VALUE	(1 << 15)
/* Maximum size of boot config is 32KB - 1 */
#define XBC_DATA_MAX	(XBC_VALUE - 1)
/* Maximum size of padded boot config in initrd trailer */
#define XBC_DATA_MAX_PADDED	(XBC_DATA_MAX + BOOTCONFIG_ALIGN - 1)

/**
 * xbc_exclude_padding() - Exclude trailing null padding bytes from size
 * @data: Bootconfig data (including padding).
 * @size: The size of @data from the bootconfig footer.
 *
 * Exclude up to BOOTCONFIG_ALIGN - 1 trailing null padding bytes while
 * keeping the terminal null byte of the bootconfig data, and return the
 * unpadded bootconfig size.
 */
static inline __init uint32_t xbc_exclude_padding(const char *data, uint32_t size)
{
	int i;

	for (i = 0; i < BOOTCONFIG_ALIGN - 1; i++) {
		if (size <= 1 || data[size - 1] != '\0' || data[size - 2] != '\0')
			break;
		size--;
	}

	return size;
}

#define XBC_NODE_MAX	8192
#define XBC_KEYLEN_MAX	256
#define XBC_DEPTH_MAX	16

typedef bool (*xbc_cmdline_filter_fn)(struct xbc_node *node, const char *key, void *data);

/* lib/string.c skip_spaces */
static char *skip_spaces(const char *str)
{
	while (isspace(*str))
		++str;
	return (char *)str;
}

/* lib/string_helpers.c strim (skip_spaces + strstrip) */
static char *strim(char *s)
{
	size_t size;
	char *end;

	size = strlen(s);
	if (!size)
		return s;

	end = s + size - 1;
	while (end >= s && isspace(*end))
		end--;
	*(end + 1) = '\0';

	return skip_spaces(s);
}

#define xbc_node_for_each_key_value(node, knode, value)			\
	for (knode = NULL, value = xbc_node_find_next_key_value(node, &knode);\
	     knode != NULL; value = xbc_node_find_next_key_value(node, &knode))

#define xbc_array_for_each_value(anode, value)				\
	for (value = xbc_node_get_data(anode); anode != NULL ;		\
	     anode = xbc_node_get_child(anode),				\
	     value = anode ? xbc_node_get_data(anode) : NULL)

/* Node tree access raw APIs */
static struct xbc_node * __init xbc_root_node(void);
static uint16_t __init xbc_node_index(struct xbc_node *node);
static struct xbc_node * __init xbc_node_get_parent(struct xbc_node *node);
static struct xbc_node * __init xbc_node_get_child(struct xbc_node *node);
static struct xbc_node * __init xbc_node_get_next(struct xbc_node *node);
static const char * __init xbc_node_get_data(struct xbc_node *node);

/**
 * xbc_node_is_value() - Test the node is a value node
 * @node: An XBC node.
 *
 * Test the @node is a value node and return true if a value node, false if not.
 */
static inline __init bool xbc_node_is_value(struct xbc_node *node)
{
	return node->data & XBC_VALUE;
}

/**
 * xbc_node_is_key() - Test the node is a key node
 * @node: An XBC node.
 *
 * Test the @node is a key node and return true if a key node, false if not.
 */
static inline __init bool xbc_node_is_key(struct xbc_node *node)
{
	return !xbc_node_is_value(node);
}

/**
 * xbc_node_is_array() - Test the node is an arraied value node
 * @node: An XBC node.
 *
 * Test the @node is an arraied value node.
 */
static inline __init bool xbc_node_is_array(struct xbc_node *node)
{
	return xbc_node_is_value(node) && node->child != 0;
}

/**
 * xbc_node_is_leaf() - Test the node is a leaf key node
 * @node: An XBC node.
 *
 * Test the @node is a leaf key node which is a key node and has a value node
 * or no child. Returns true if it is a leaf node, or false if not.
 * Note that the leaf node can have subkey nodes in addition to the
 * value node.
 */
static inline __init bool xbc_node_is_leaf(struct xbc_node *node)
{
	return xbc_node_is_key(node) &&
		(!node->child || xbc_node_is_value(xbc_node_get_child(node)));
}


static struct xbc_node *xbc_nodes __initdata;
static int xbc_node_num __initdata;
static char *xbc_data __initdata;
static size_t xbc_data_size __initdata;
static struct xbc_node *last_parent __initdata;
static const char *xbc_err_msg __initdata;
static int xbc_err_pos __initdata;
static int open_brace[XBC_DEPTH_MAX] __initdata;
static int brace_index __initdata;

#ifdef __KERNEL__
static inline void * __init xbc_alloc_mem(size_t size)
{
	return memblock_alloc(size, SMP_CACHE_BYTES);
}

static inline void __init xbc_free_mem(void *addr, size_t size)
{
	memblock_free(addr, size);
}

#else /* !__KERNEL__ */

static inline void *xbc_alloc_mem(size_t size)
{
	return calloc(1, size);
}

static inline void xbc_free_mem(void *addr, size_t size)
{
	free(addr);
}
#endif

/**
 * xbc_get_info() - Get the information of loaded boot config
 * @node_size: A pointer to store the number of nodes.
 * @data_size: A pointer to store the size of bootconfig data.
 *
 * Get the number of used nodes in @node_size if it is not NULL,
 * and the size of bootconfig data in @data_size if it is not NULL.
 * Return 0 if the boot config is initialized, or return -ENODEV.
 */
static int __init xbc_get_info(int *node_size, size_t *data_size)
{
	if (!xbc_data)
		return -ENODEV;

	if (node_size)
		*node_size = xbc_node_num;
	if (data_size)
		*data_size = xbc_data_size;
	return 0;
}

static int __init xbc_parse_error(const char *msg, const char *p)
{
	xbc_err_msg = msg;
	xbc_err_pos = (int)(p - xbc_data);

	return -EINVAL;
}

/**
 * xbc_root_node() - Get the root node of extended boot config
 *
 * Return the address of root node of extended boot config. If the
 * extended boot config is not initialized, return NULL.
 */
static struct xbc_node * __init xbc_root_node(void)
{
	if (unlikely(!xbc_data))
		return NULL;

	return xbc_nodes;
}

/**
 * xbc_node_index() - Get the index of XBC node
 * @node: A target node of getting index.
 *
 * Return the index number of @node in XBC node list.
 */
static uint16_t __init xbc_node_index(struct xbc_node *node)
{
	return (uint16_t)(node - &xbc_nodes[0]);
}

/**
 * xbc_node_get_parent() - Get the parent XBC node
 * @node: An XBC node.
 *
 * Return the parent node of @node. If the node is top node of the tree,
 * return NULL.
 */
static struct xbc_node * __init xbc_node_get_parent(struct xbc_node *node)
{
	return node->parent == XBC_NODE_MAX ? NULL : &xbc_nodes[node->parent];
}

/**
 * xbc_node_get_child() - Get the child XBC node
 * @node: An XBC node.
 *
 * Return the first child node of @node. If the node has no child, return
 * NULL.
 */
static struct xbc_node * __init xbc_node_get_child(struct xbc_node *node)
{
	return node->child ? &xbc_nodes[node->child] : NULL;
}

/**
 * xbc_node_get_next() - Get the next sibling XBC node
 * @node: An XBC node.
 *
 * Return the NEXT sibling node of @node. If the node has no next sibling,
 * return NULL. Note that even if this returns NULL, it doesn't mean @node
 * has no siblings. (You also has to check whether the parent's child node
 * is @node or not.)
 */
static struct xbc_node * __init xbc_node_get_next(struct xbc_node *node)
{
	return node->next ? &xbc_nodes[node->next] : NULL;
}

/**
 * xbc_node_get_data() - Get the data of XBC node
 * @node: An XBC node.
 *
 * Return the data (which is always a null terminated string) of @node.
 * If the node has invalid data, warn and return NULL.
 */
static const char * __init xbc_node_get_data(struct xbc_node *node)
{
	size_t offset = node->data & ~XBC_VALUE;

	if (WARN_ON(offset >= xbc_data_size))
		return NULL;

	return xbc_data + offset;
}

static inline struct xbc_node * __init xbc_node_get_subkey(struct xbc_node *node)
{
	struct xbc_node *child = xbc_node_get_child(node);

	if (child && xbc_node_is_value(child))
		return xbc_node_get_next(child);
	else
		return child;
}

static bool __init
xbc_node_match_prefix(struct xbc_node *node, const char **prefix)
{
	const char *p = xbc_node_get_data(node);
	size_t len = strlen(p);

	if (strncmp(*prefix, p, len))
		return false;

	p = *prefix + len;
	if (*p == '.')
		p++;
	else if (*p != '\0')
		return false;
	*prefix = p;

	return true;
}

/**
 * xbc_node_find_subkey() - Find a subkey node which matches given key
 * @parent: An XBC node.
 * @key: A key string.
 *
 * Search a key node under @parent which matches @key. The @key can contain
 * several words jointed with '.'. If @parent is NULL, this searches the
 * node from whole tree. Return NULL if no node is matched.
 */
static struct xbc_node * __init
xbc_node_find_subkey(struct xbc_node *parent, const char *key)
{
	struct xbc_node *node;

	if (parent)
		node = xbc_node_get_subkey(parent);
	else
		node = xbc_root_node();

	while (node && xbc_node_is_key(node)) {
		if (!xbc_node_match_prefix(node, &key))
			node = xbc_node_get_next(node);
		else if (*key != '\0')
			node = xbc_node_get_subkey(node);
		else
			break;
	}

	return node;
}

/**
 * xbc_node_find_value() - Find a value node which matches given key
 * @parent: An XBC node.
 * @key: A key string.
 * @vnode: A container pointer of found XBC node.
 *
 * Search a value node under @parent whose (parent) key node matches @key,
 * store it in *@vnode, and returns the value string.
 * The @key can contain several words jointed with '.'. If @parent is NULL,
 * this searches the node from whole tree. Return the value string if a
 * matched key found, return NULL if no node is matched.
 * Note that this returns 0-length string and stores NULL in *@vnode if the
 * key has no value. And also it will return the value of the first entry if
 * the value is an array.
 */
static const char * __init
xbc_node_find_value(struct xbc_node *parent, const char *key,
		    struct xbc_node **vnode)
{
	struct xbc_node *node = xbc_node_find_subkey(parent, key);

	if (!node || !xbc_node_is_key(node))
		return NULL;

	node = xbc_node_get_child(node);
	if (node && !xbc_node_is_value(node))
		return NULL;

	if (vnode)
		*vnode = node;

	return node ? xbc_node_get_data(node) : "";
}

/**
 * xbc_node_compose_key_after() - Compose partial key string of the XBC node
 * @root: Root XBC node
 * @node: Target XBC node.
 * @buf: A buffer to store the key.
 * @size: The size of the @buf.
 *
 * Compose the partial key of the @node into @buf, which is starting right
 * after @root (@root is not included.) If @root is NULL, this returns full
 * key words of @node.
 * Returns the total length of the key stored in @buf. Returns -EINVAL
 * if @node is NULL or @root is not the ancestor of @node or @root is @node,
 * or returns -ERANGE if the key depth is deeper than max depth.
 * This is expected to be used with xbc_find_node() to list up all (child)
 * keys under given key.
 */
static int __init xbc_node_compose_key_after(struct xbc_node *root,
				      struct xbc_node *node,
				      char *buf, size_t size)
{
	uint16_t keys[XBC_DEPTH_MAX];
	int depth = 0, ret = 0, total = 0;

	while (node && xbc_node_is_value(node))
		node = xbc_node_get_parent(node);

	if (!node || node == root)
		return -EINVAL;

	while (node && node != root) {
		if (depth == XBC_DEPTH_MAX)
			return -ERANGE;
		keys[depth++] = xbc_node_index(node);
		node = xbc_node_get_parent(node);
	}
	if (!node && root)
		return -EINVAL;

	while (--depth >= 0) {
		node = xbc_nodes + keys[depth];
		ret = snprintf(buf, size, "%s%s", xbc_node_get_data(node),
			       depth ? "." : "");
		if (ret < 0)
			return ret;
		if (ret >= size) {
			size = 0;
		} else {
			size -= ret;
			buf += ret;
		}
		total += ret;
	}

	return total;
}

/**
 * xbc_node_find_next_leaf() - Find the next leaf node under given node
 * @root: An XBC root node
 * @node: An XBC node which starts from.
 *
 * Search the next leaf node (which means the terminal key node) of @node
 * under @root node (including @root node itself).
 * Return the next node or NULL if next leaf node is not found.
 */
static struct xbc_node * __init xbc_node_find_next_leaf(struct xbc_node *root,
						 struct xbc_node *node)
{
	struct xbc_node *next;

	if (unlikely(!xbc_data))
		return NULL;

	if (!node) {	/* First try */
		node = root;
		if (!node)
			node = xbc_nodes;
	} else {
		/* Leaf node may have a subkey */
		next = xbc_node_get_subkey(node);
		if (next) {
			node = next;
			goto found;
		}

		if (node == root)	/* @root was a leaf, no child node. */
			return NULL;

		while (!node->next) {
			node = xbc_node_get_parent(node);
			if (node == root)
				return NULL;
			/* User passed a node which is not under parent */
			if (WARN_ON(!node))
				return NULL;
		}
		node = xbc_node_get_next(node);
	}

found:
	while (node && !xbc_node_is_leaf(node))
		node = xbc_node_get_child(node);

	return node;
}

/**
 * xbc_node_find_next_key_value() - Find the next key-value pair nodes
 * @root: An XBC root node
 * @leaf: A container pointer of XBC node which starts from.
 *
 * Search the next leaf node (which means the terminal key node) of *@leaf
 * under @root node. Returns the value and update *@leaf if next leaf node
 * is found, or NULL if no next leaf node is found.
 * Note that this returns 0-length string if the key has no value, or
 * the value of the first entry if the value is an array.
 */
static const char * __init xbc_node_find_next_key_value(struct xbc_node *root,
						 struct xbc_node **leaf)
{
	/* tip must be passed */
	if (WARN_ON(!leaf))
		return NULL;

	*leaf = xbc_node_find_next_leaf(root, *leaf);
	if (!*leaf)
		return NULL;
	if ((*leaf)->child)
		return xbc_node_get_data(xbc_node_get_child(*leaf));
	else
		return "";	/* No value key */
}

static char xbc_namebuf[XBC_KEYLEN_MAX] __initdata;

#define rest(dst, end) ((end) > (dst) ? (end) - (dst) : 0)

/**
 * xbc_snprint_cmdline_filter() - Render bootconfig keys as cmdline string
 * @buf: Destination buffer (may be NULL when @size is 0 to query the length)
 * @size: Size of @buf in bytes
 * @root: Subtree root whose key=value pairs should be rendered
 * @filter: Filter callback (returns true to include, false to skip; may be NULL)
 * @data: Private context passed to @filter
 *
 * Walk all key/value pairs under @root and emit them as a space-separated
 * cmdline string into @buf. Values containing whitespace are quoted with
 * double quotes. Keys for which @filter returns false are omitted.
 * Returns the number of bytes that would be written if @buf were large enough
 * (matching snprintf semantics), or a negative errno on failure.
 */
static int __init xbc_snprint_cmdline_filter(char *buf, size_t size, struct xbc_node *root,
				      xbc_cmdline_filter_fn filter, void *data)
{
	struct xbc_node *knode, *vnode;
	const char *val, *q;
	size_t len = 0;
	int ret;

	/*
	 * Track the running written length rather than advancing @buf, so we
	 * never form "buf + size" or "buf += ret" while @buf is NULL (the
	 * size-probe call passes buf=NULL, size=0). NULL pointer arithmetic
	 * is undefined behavior and trips host UBSan / FORTIFY_SOURCE when
	 * this renderer runs at kernel build time. snprintf(NULL, 0, ...)
	 * itself is well defined and returns the would-be length.
	 */
	xbc_node_for_each_key_value(root, knode, val) {
		/*
		 * An empty or value-only @root (e.g. "kernel {}" or
		 * "kernel = x", possibly alongside "kernel.foo = bar")
		 * yields @root itself here. Skip it: composing a key for it
		 * would fail with -EINVAL, yet any real descendant keys must
		 * still be rendered. An entirely empty subtree then renders
		 * nothing and returns 0 rather than an error.
		 */
		if (knode == root)
			continue;

		ret = xbc_node_compose_key_after(root, knode,
					xbc_namebuf, XBC_KEYLEN_MAX);
		if (ret < 0)
			return ret;

		if (filter && !filter(knode, xbc_namebuf, data))
			continue;

		vnode = xbc_node_get_child(knode);
		if (!vnode) {
			ret = snprintf(buf && len < size ? buf + len : NULL,
				       rest(len, size), "%s ", xbc_namebuf);
			if (ret < 0)
				return ret;
			len += ret;
			continue;
		}
		xbc_array_for_each_value(vnode, val) {
			/*
			 * For prettier and more readable /proc/cmdline, only
			 * quote the value when necessary, i.e. when it contains
			 * whitespace.
			 */
			q = strpbrk(val, " \t\r\n") ? "\"" : "";
			ret = snprintf(buf && len < size ? buf + len : NULL,
				       rest(len, size),
				       "%s=%s%s%s ", xbc_namebuf, q, val, q);
			if (ret < 0)
				return ret;
			len += ret;
		}
	}

	return len;
}
#undef rest

/* XBC parse and tree build */

static int __init xbc_init_node(struct xbc_node *node, char *data, uint16_t flag)
{
	long offset = data - xbc_data;

	if (WARN_ON(offset < 0 || offset >= XBC_DATA_MAX))
		return -EINVAL;

	node->data = (uint16_t)offset | flag;
	node->child = 0;
	node->next = 0;

	return 0;
}

static struct xbc_node * __init xbc_add_node(char *data, uint16_t flag)
{
	struct xbc_node *node;

	if (xbc_node_num == XBC_NODE_MAX)
		return NULL;

	node = &xbc_nodes[xbc_node_num];
	if (xbc_init_node(node, data, flag) < 0)
		return NULL;
	xbc_node_num++;

	return node;
}

static inline __init struct xbc_node *xbc_last_sibling(struct xbc_node *node)
{
	while (node->next)
		node = xbc_node_get_next(node);

	return node;
}

static inline __init struct xbc_node *xbc_last_child(struct xbc_node *node)
{
	while (node->child)
		node = xbc_node_get_child(node);

	return node;
}

static struct xbc_node * __init __xbc_add_sibling(char *data, uint16_t flag, bool head)
{
	struct xbc_node *sib, *node = xbc_add_node(data, flag);

	if (node) {
		if (!last_parent) {
			/* Ignore @head in this case */
			node->parent = XBC_NODE_MAX;
			sib = xbc_last_sibling(xbc_nodes);
			sib->next = xbc_node_index(node);
		} else {
			node->parent = xbc_node_index(last_parent);
			if (!last_parent->child || head) {
				node->next = last_parent->child;
				last_parent->child = xbc_node_index(node);
			} else {
				sib = xbc_node_get_child(last_parent);
				sib = xbc_last_sibling(sib);
				sib->next = xbc_node_index(node);
			}
		}
	} else {
		xbc_parse_error("Too many nodes", data);
	}

	return node;
}

static inline struct xbc_node * __init xbc_add_sibling(char *data, uint16_t flag)
{
	return __xbc_add_sibling(data, flag, false);
}

static inline struct xbc_node * __init xbc_add_head_sibling(char *data, uint16_t flag)
{
	return __xbc_add_sibling(data, flag, true);
}

static inline __init struct xbc_node *xbc_add_child(char *data, uint16_t flag)
{
	struct xbc_node *node = xbc_add_sibling(data, flag);

	if (node)
		last_parent = node;

	return node;
}

static inline __init bool xbc_valid_keyword(char *key)
{
	if (key[0] == '\0')
		return false;

	while (isalnum(*key) || *key == '-' || *key == '_')
		key++;

	return *key == '\0';
}

static char *skip_comment(char *p)
{
	char *ret;

	ret = strchr(p, '\n');
	if (!ret)
		ret = p + strlen(p);
	else
		ret++;

	return ret;
}

static char *skip_spaces_until_newline(char *p)
{
	while (isspace(*p) && *p != '\n')
		p++;
	return p;
}

static int __init __xbc_open_brace(char *p)
{
	/* Push the last key as open brace */
	if (brace_index >= XBC_DEPTH_MAX)
		return xbc_parse_error("Exceed max depth of braces", p);
	open_brace[brace_index++] = xbc_node_index(last_parent);

	return 0;
}

static int __init __xbc_close_brace(char *p)
{
	brace_index--;
	if (!last_parent || brace_index < 0 ||
	    (open_brace[brace_index] != xbc_node_index(last_parent)))
		return xbc_parse_error("Unexpected closing brace", p);

	if (brace_index == 0)
		last_parent = NULL;
	else
		last_parent = &xbc_nodes[open_brace[brace_index - 1]];

	return 0;
}

/*
 * Return delimiter or error, no node added. As same as lib/cmdline.c,
 * you can use " around spaces, but can't escape " for value.
 * *@__v must point real value string. (not including spaces before value.)
 */
static int __init __xbc_parse_value(char **__v, char **__n)
{
	char *p, *v = *__v;
	int c, quotes = 0;

	if (*v == '"' || *v == '\'') {
		quotes = *v;
		v++;
	}
	p = v - 1;
	while ((c = *++p)) {
		if (!isprint(c) && !isspace(c))
			return xbc_parse_error("Non printable value", p);
		if (quotes) {
			if (c != quotes)
				continue;
			quotes = 0;
			*p++ = '\0';
			p = skip_spaces_until_newline(p);
			c = *p;
			if (c && !strchr(",;\n#}", c))
				return xbc_parse_error("No value delimiter", p);
			if (*p)
				p++;
			goto skip_trim;
		}
		if (strchr(",;\n#}", c)) {
			*p++ = '\0';
			break;
		}
	}
	if (quotes)
		return xbc_parse_error("No closing quotes", p);
	v = strim(v);
skip_trim:
	if (c == '#') {
		p = skip_comment(p);
		c = '\n';	/* A comment must be treated as a newline */
	}
	*__n = p;
	*__v = v;

	return c;
}

static int __init xbc_parse_array(char **__v)
{
	struct xbc_node *node;
	char *next;
	int c = 0;

	if (last_parent->child)
		last_parent = xbc_node_get_child(last_parent);

	do {
		/* Search the next array value beyond comments and empty lines */
		next = skip_spaces(*__v);
		while (*next == '#') {
			next = skip_comment(next);
			next = skip_spaces(next);
		}
		*__v = next;
		c = __xbc_parse_value(__v, &next);
		if (c < 0)
			return c;

		node = xbc_add_child(*__v, XBC_VALUE);
		if (!node)
			return -ENOMEM;
		*__v = next;
	} while (c == ',');

	return c;
}

static inline __init
struct xbc_node *find_match_node(struct xbc_node *node, char *k)
{
	while (node) {
		if (!strcmp(xbc_node_get_data(node), k))
			break;
		node = xbc_node_get_next(node);
	}
	return node;
}

static int __init __xbc_add_key(char *k)
{
	struct xbc_node *node, *child;

	if (!xbc_valid_keyword(k))
		return xbc_parse_error("Invalid keyword", k);

	if (unlikely(xbc_node_num == 0))
		goto add_node;

	if (!last_parent) {	/* the first level */
		node = find_match_node(xbc_nodes, k);
	} else {
		child = xbc_node_get_child(last_parent);
		/* Since the value node is the first child, skip it. */
		if (child && xbc_node_is_value(child))
			child = xbc_node_get_next(child);
		node = find_match_node(child, k);
	}

	if (node) {
		last_parent = node;
	} else {
add_node:
		node = xbc_add_child(k, XBC_KEY);
		if (!node)
			return -ENOMEM;
	}
	return 0;
}

static int __init __xbc_parse_keys(char *k)
{
	char *p;
	int ret;

	k = strim(k);
	while ((p = strchr(k, '.'))) {
		*p++ = '\0';
		ret = __xbc_add_key(k);
		if (ret)
			return ret;
		k = p;
	}

	return __xbc_add_key(k);
}

static int __init xbc_parse_kv(char **k, char *v, int op)
{
	struct xbc_node *prev_parent = last_parent;
	struct xbc_node *child;
	char *next;
	int c, ret;

	ret = __xbc_parse_keys(*k);
	if (ret)
		return ret;

	v = skip_spaces_until_newline(v);
	/* If there is a comment, this has an empty value. */
	if (*v == '#') {
		next = skip_comment(v);
		*v = '\0';
		c = '\n';
	} else {
		c = __xbc_parse_value(&v, &next);
		if (c < 0)
			return c;
	}

	child = xbc_node_get_child(last_parent);
	if (child && xbc_node_is_value(child)) {
		if (op == '=')
			return xbc_parse_error("Value is redefined", v);
		if (op == ':') {
			unsigned short nidx = child->next;

			if (xbc_init_node(child, v, XBC_VALUE) < 0)
				return xbc_parse_error("Failed to override value", v);
			child->next = nidx;	/* keep subkeys */
			goto array;
		}
		/* op must be '+' */
		last_parent = xbc_last_child(child);
	}
	/* The value node should always be the first child */
	if (!xbc_add_head_sibling(v, XBC_VALUE))
		return -ENOMEM;

array:
	if (c == ',') {	/* Array */
		c = xbc_parse_array(&next);
		if (c < 0)
			return c;
	}

	last_parent = prev_parent;

	if (c == '}') {
		ret = __xbc_close_brace(next - 1);
		if (ret < 0)
			return ret;
	}

	*k = next;

	return 0;
}

static int __init xbc_parse_key(char **k, char *n)
{
	struct xbc_node *prev_parent = last_parent;
	int ret;

	*k = strim(*k);
	if (**k != '\0') {
		ret = __xbc_parse_keys(*k);
		if (ret)
			return ret;
		last_parent = prev_parent;
	}
	*k = n;

	return 0;
}

static int __init xbc_open_brace(char **k, char *n)
{
	int ret;

	ret = __xbc_parse_keys(*k);
	if (ret)
		return ret;
	*k = n;

	return __xbc_open_brace(n - 1);
}

static int __init xbc_close_brace(char **k, char *n)
{
	int ret;

	ret = xbc_parse_key(k, n);
	if (ret)
		return ret;
	/* k is updated in xbc_parse_key() */

	return __xbc_close_brace(n - 1);
}

#ifndef __KERNEL__
/* Sanity check for regression: node indices must be within bounds */
static int __init xbc_sanity_check_tree(void)
{
	int i;

	for (i = 0; i < xbc_node_num; i++) {
		if (xbc_nodes[i].next >= xbc_node_num) {
			return xbc_parse_error("No closing brace",
				xbc_node_get_data(xbc_nodes + i));
		}
		if (xbc_nodes[i].child >= xbc_node_num) {
			return xbc_parse_error("Broken child node",
				xbc_node_get_data(xbc_nodes + i));
		}
	}

	return 0;
}
#endif

static int __init xbc_verify_tree(void)
{
	int depth;
	size_t len, wlen;
	struct xbc_node *n, *m;

	/* Brace closing */
	if (brace_index) {
		n = &xbc_nodes[open_brace[brace_index - 1]];
		return xbc_parse_error("Brace is not closed",
					xbc_node_get_data(n));
	}

	/* Empty tree */
	if (xbc_node_num == 0) {
		xbc_parse_error("Empty config", xbc_data);
		return -ENOENT;
	}

	/* Key tree limitation check */
	n = &xbc_nodes[0];
	depth = 1;
	len = 0;

	while (n) {
		wlen = strlen(xbc_node_get_data(n)) + 1;
		len += wlen;
		if (len > XBC_KEYLEN_MAX)
			return xbc_parse_error("Too long key length",
				xbc_node_get_data(n));

		m = xbc_node_get_subkey(n);
		if (m) {
			n = m;
			depth++;
			if (depth > XBC_DEPTH_MAX)
				return xbc_parse_error("Too many key words",
						xbc_node_get_data(n));
			continue;
		}
		len -= wlen;
		m = xbc_node_get_next(n);
		while (!m) {
			n = xbc_node_get_parent(n);
			if (!n)
				break;
			len -= strlen(xbc_node_get_data(n)) + 1;
			depth--;
			m = xbc_node_get_next(n);
		}
		n = m;
	}

	return 0;
}

/* Need to setup xbc_data and xbc_nodes before call this. */
static int __init xbc_parse_tree(void)
{
	char *p, *q;
	int ret = 0, c;

	last_parent = NULL;
	p = xbc_data;
	do {
		q = strpbrk(p, "{}=+;:\n#");
		if (!q) {
			p = skip_spaces(p);
			if (*p != '\0')
				ret = xbc_parse_error("No delimiter", p);
			break;
		}

		c = *q;
		*q++ = '\0';
		switch (c) {
		case ':':
		case '+':
			if (*q++ != '=') {
				ret = xbc_parse_error(c == '+' ?
						"Wrong '+' operator" :
						"Wrong ':' operator",
							q - 2);
				break;
			}
			fallthrough;
		case '=':
			ret = xbc_parse_kv(&p, q, c);
			break;
		case '{':
			ret = xbc_open_brace(&p, q);
			break;
		case '#':
			q = skip_comment(q);
			fallthrough;
		case ';':
		case '\n':
			ret = xbc_parse_key(&p, q);
			break;
		case '}':
			ret = xbc_close_brace(&p, q);
			break;
		}
	} while (!ret);

	if (!ret) {
		while (p < xbc_data + xbc_data_size - 1 && *p == '\0')
			p++;
		if (p < xbc_data + xbc_data_size - 1)
			ret = xbc_parse_error("Unexpected data after null character", p);
	}

	return ret;
}

/**
 * xbc_exit() - Clean up all parsed bootconfig
 *
 * This clears all data structures of parsed bootconfig on memory.
 * If you need to reuse xbc_init() with new boot config, you can
 * use this.
 */
static void __init xbc_exit(void)
{
	xbc_free_mem(xbc_data, xbc_data_size);
	xbc_data = NULL;
	xbc_data_size = 0;
	xbc_node_num = 0;
	xbc_free_mem(xbc_nodes, sizeof(struct xbc_node) * XBC_NODE_MAX);
	xbc_nodes = NULL;
	brace_index = 0;
}

/**
 * xbc_init() - Parse given XBC file and build XBC internal tree
 * @data: The boot config text original data
 * @size: The size of @data
 * @emsg: A pointer of const char * to store the error message
 * @epos: A pointer of int to store the error position
 *
 * This parses the boot config text in @data. @size must be smaller
 * than XBC_DATA_MAX.
 * Return the number of stored nodes (>0) if succeeded, or -errno
 * if there is any error.
 * In error cases, @emsg will be updated with an error message and
 * @epos will be updated with the error position which is the byte offset
 * of @buf. If the error is not a parser error, @epos will be -1.
 */
static int __init xbc_init(const char *data, size_t size, const char **emsg, int *epos)
{
	int ret;

	if (epos)
		*epos = -1;

	if (xbc_data) {
		if (emsg)
			*emsg = "Bootconfig is already initialized";
		return -EBUSY;
	}
	if (size > XBC_DATA_MAX || size == 0) {
		if (emsg)
			*emsg = size ? "Config data is too big" :
				"Config data is empty";
		return -ERANGE;
	}

	xbc_data = xbc_alloc_mem(size + 1);
	if (!xbc_data) {
		if (emsg)
			*emsg = "Failed to allocate bootconfig data";
		return -ENOMEM;
	}
	memcpy(xbc_data, data, size);
	xbc_data[size] = '\0';
	xbc_data_size = size + 1;

	xbc_nodes = xbc_alloc_mem(sizeof(struct xbc_node) * XBC_NODE_MAX);
	if (!xbc_nodes) {
		if (emsg)
			*emsg = "Failed to allocate bootconfig nodes";
		xbc_exit();
		return -ENOMEM;
	}

	ret = xbc_parse_tree();
	if (!ret)
		ret = xbc_verify_tree();
#ifndef __KERNEL__
	if (!ret)
		ret = xbc_sanity_check_tree();
#endif

	if (ret < 0) {
		if (epos)
			*epos = xbc_err_pos;
		if (emsg)
			*emsg = xbc_err_msg;
		xbc_exit();
	} else {
		ret = xbc_node_num;
	}

	return ret;
}

static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static void mix_tree(void) {
    int ns; size_t ds;
    mix(xbc_get_info(&ns, &ds));
    mix((uint64_t)ns); mix((uint64_t)ds);
    for (int i = 0; i < ns; i++) {
        struct xbc_node *n = &xbc_nodes[i];
        mix(n->next); mix(n->child); mix(n->parent); mix(n->data);
    }
    /* walk find/compose/snprint outputs */
    struct xbc_node *knode = NULL;
    const char *val;
    static char buf[512];
    xbc_node_for_each_key_value(xbc_root_node(), knode, val) {
        mix(strlen(val));
        for (const char *p = val; *p && p < val + 32; p++) mix(*p);
        int kl = xbc_node_compose_key_after(NULL, knode, buf, sizeof(buf));
        mix(kl);
        if (kl > 0) for (int i = 0; i < kl && i < 48; i++) mix(buf[i]);
    }
    static char cl[1024];
    int cln = xbc_snprint_cmdline_filter(cl, sizeof(cl), xbc_root_node(), NULL, NULL);
    mix(cln);
    for (int i = 0; i < cln && i < 96; i++) mix(cl[i]);
}

static int run(const char *cfg, size_t len) {
    const char *emsg = NULL; int epos = -1;
    int ret = xbc_init(cfg, len, &emsg, &epos);
    mix((uint64_t)ret);
    if (emsg) { for (const char *p = emsg; *p; p++) mix(*p); }
    mix((uint64_t)epos);
    if (ret > 0) mix_tree();
    xbc_exit();
    return ret;
}

/* sel: 0=directed valid configs, 1=error configs, 2=mutations, 3=fuzz text;
   n=iterations; seed=prng; spare=unused */
int64_t wrap_xbc(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1; mix((uint64_t)seed);
    int ncase = (int)(n < 0 ? -(n % 16) : n % 16);
    mix(sel); mix(ncase);
    static char text[33000];
    for (int i = 0; i < ncase; i++) {
        switch (sel) {
        case 0: {
            static const char *cfgs[] = {
                "key = value",
                "key = value\n",
                "a.b.c = 1",
                "a.b.c = 1\na.b.d = 2",
                "key = \"quoted value\"",
                "key = 'single'",
                "key = v1, v2, v3",
                "key += v2\nkey += v3",
                "key = 1\nkey += 2\nkey += 3",
                "a {\n b = 1\n c = 2\n}",
                "a { b = 1 }\nc = 2",
                "a.b { c = 1\nd = 2 }",
                "key = # comment only value\n",
                "# full line comment\nkey = value\n",
                "key = value ; trailing\n",
                "a = 1\nb = 2\nc = 3\n",
                "key =\n",
                "key\n",
                "a { b { c { d = 1 } } }",
                "x = a, b, c, d, e, f",
                "key = value\nkey = other",   /* redefined */
                "key = v\nkey : v2",          /* override */
                "key = v\nkey : v2, v3",      /* override to array */
                "open {\nkey = v\n",           /* unclosed brace */
                "key = \"unterminated",
                "key = 'unterminated",
            };
            for (unsigned c = 0; c < sizeof(cfgs)/sizeof(cfgs[0]); c++)
                mix(run(cfgs[c], strlen(cfgs[c])));
            break; }
        case 1: {
            static const char *errs[] = {
                "",                              /* empty */
                "key = \x01\x02",                /* non printable */
                "1key = v",                      /* invalid keyword */
                "k-ey_1 = v",                    /* valid chars */
                "key = v extra",                 /* no delimiter */
                "a { b = 1",                     /* brace not closed */
                "a }\n",                         /* unexpected close */
                "a { b { c = 1 } }\n}",          /* extra close */
                "key = v\n\x01",                 /* garbage after */
                "key = v\x7f\n",                 /* DEL char */
                "a.b.c.d.e.f.g.h.i.j.k.l = 1",   /* too deep keys */
                "a { b { c { d { e { f { g { h { i { j { k = 1 } } } } } } } } } }", /* depth */
            };
            for (unsigned c = 0; c < sizeof(errs)/sizeof(errs[0]); c++)
                mix(run(errs[c], strlen(errs[c])));
            /* too big */
            memset(text, 'a', 32000); text[31999] = '\n';
            mix(run(text, 32000));
            break; }
        case 2: { /* mutations of a valid config */
            const char *base = "a.b = 1\nc { d = \"two\", three\n e += 4 }\nf = 5\n";
            for (int k = 0; k < 40; k++) {
                size_t bl = strlen(base);
                memcpy(text, base, bl + 1);
                int nmut = 1 + xr() % 4;
                for (int m = 0; m < nmut; m++) {
                    int pos = xr() % bl;
                    switch (xr() % 3) {
                    case 0: text[pos] = "{}=+;:\n#\"'"[xr() % 10]; break;
                    case 1: text[pos] = (unsigned char)xr(); break;
                    default: text[pos] = ' '; break;
                    }
                }
                mix(run(text, bl));
            }
            break; }
        default: { /* random text */
            for (int k = 0; k < 24; k++) {
                int len = 1 + xr() % 200;
                for (int j = 0; j < len; j++) {
                    unsigned v = xr() % 100;
                    if (v < 55) text[j] = "abcdefghijklmnopqrstuvwxyz=.,{};:'\" \n#-_"[xr() % 39];
                    else if (v < 70) text[j] = (unsigned char)('0' + xr() % 10);
                    else if (v < 85) text[j] = (unsigned char)('A' + xr() % 26);
                    else text[j] = (unsigned char)xr();
                }
                text[len] = '\0';
                mix(run(text, len));
            }
            break; }
        }
    }
    return (int64_t)D;
}
