#!/bin/sh
set -e
LINUX_REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$LINUX_REF/$file" 2>/dev/null; then
        echo "DRIFT: $label ($file): needle not found"
        fails=$((fails + 1))
    fi
}
check lib/bootconfig.c 'static struct xbc_node *xbc_nodes __initdata;' 'node array static'
check lib/bootconfig.c 'node->data = (uint16_t)offset | flag;' 'data offset + flag packing'
check lib/bootconfig.c 'node->parent = XBC_NODE_MAX;' 'top-level parent sentinel'
check lib/bootconfig.c 'sib = xbc_last_sibling(xbc_nodes);' 'top-level sibling chain'
check lib/bootconfig.c 'node->next = last_parent->child;' 'head sibling insert'
check lib/bootconfig.c "if (key[0] == '\\0')" 'valid keyword empty check'
check lib/bootconfig.c "while (isalnum(*key) || *key == '-' || *key == '_')" 'valid keyword charset'
check lib/bootconfig.c 'quotes = 0;' 'quote close'
check lib/bootconfig.c 'v = strim(v);' 'value trim'
check lib/bootconfig.c "if (c == '#') {" 'comment as newline'
check lib/bootconfig.c 'node = xbc_add_child(*__v, XBC_VALUE);' 'array value add'
check lib/bootconfig.c 'node = find_match_node(xbc_nodes, k);' 'top-level key dedup'
check lib/bootconfig.c 'if (child && xbc_node_is_value(child))' 'value-first-child skip'
check lib/bootconfig.c 'return xbc_parse_error("Value is redefined", v);' 'redefined value'
check lib/bootconfig.c 'if (xbc_init_node(child, v, XBC_VALUE) < 0)' 'override reinit'
check lib/bootconfig.c 'last_parent = xbc_last_child(child);' 'append to array tail'
check lib/bootconfig.c 'if (!xbc_add_head_sibling(v, XBC_VALUE))' 'value as first child'
check lib/bootconfig.c 'ret = __xbc_close_brace(next - 1);' 'close brace on kv'
check lib/bootconfig.c 'q = strpbrk(p, "{}=+;:\n#");' 'delimiter scan'
check lib/bootconfig.c "ret = xbc_parse_error(c == '+' ?" 'wrong operator message'
check lib/bootconfig.c "while (p < xbc_data + xbc_data_size - 1 && *p == '\\0')" 'trailing NUL skip'
check lib/bootconfig.c 'xbc_parse_error("Unexpected data after null character", p);' 'post-null data'
check lib/bootconfig.c 'if (brace_index) {' 'verify: unclosed brace'
check lib/bootconfig.c 'xbc_parse_error("Empty config", xbc_data);' 'verify: empty config'
check lib/bootconfig.c 'if (len > XBC_KEYLEN_MAX)' 'verify: key length'
check lib/bootconfig.c 'if (depth > XBC_DEPTH_MAX)' 'verify: key depth'
check lib/bootconfig.c 'if (size > XBC_DATA_MAX || size == 0) {' 'init size bounds'
check lib/bootconfig.c 'memcpy(xbc_data, data, size);' 'config copy'
check lib/bootconfig.c 'ret = xbc_parse_tree();' 'parse entry'
check lib/bootconfig.c 'if (!ret)' 'verify after parse'
check include/linux/bootconfig.h 'uint16_t next;' 'node layout'
check include/linux/bootconfig.h '#define XBC_VALUE	(1 << 15)' 'value flag bit'
check include/linux/bootconfig.h '#define XBC_NODE_MAX	8192' 'node cap'
check include/linux/bootconfig.h '#define XBC_KEYLEN_MAX	256' 'key length cap'
check include/linux/bootconfig.h '#define XBC_DEPTH_MAX	16' 'depth cap'
check lib/bootconfig.c 'return node->parent == XBC_NODE_MAX ? NULL : &xbc_nodes[node->parent];' 'parent accessor'
check lib/bootconfig.c 'return node->child ? &xbc_nodes[node->child] : NULL;' 'child accessor'
check include/linux/bootconfig.h 'return xbc_node_is_value(node) && node->child != 0;' 'array test'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
