#!/bin/sh
set -e
LINUX_REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$LINUX_REF/$file" 2>/dev/null; then
        echo "DRIFT: $label ($file)"
        fails=$((fails + 1))
    fi
}
check lib/nlattr.c '#define MAX_POLICY_RECURSION_DEPTH	10' 'recursion depth cap'
check lib/nlattr.c 'static int __nla_validate_parse(const struct nlattr *head, int len, int maxtype,' 'parse core'
check lib/nlattr.c 'static int validate_nla_bitfield32(const struct nlattr *nla,' 'bitfield32 validator'
check lib/nlattr.c 'static int nla_validate_array(const struct nlattr *head, int len, int maxtype,' 'array validator'
check lib/nlattr.c '			NL_SET_ERR_MSG_ATTR_POL(extack, entry, policy,' 'array nested error path'
check lib/nlattr.c 'void nla_get_range_unsigned(const struct nla_policy *pt,' 'unsigned range'
check lib/nlattr.c 'static int nla_validate_mask(const struct nla_policy *pt,' 'mask validator'
check lib/nlattr.c '	u16 strict_start_type = policy[0].strict_start_type;' 'strict start type'
check lib/nlattr.c '"NLA_F_NESTED is missing");' 'missing nested flag msg'
check lib/nlattr.c '		NL_SET_ERR_MSG_ATTR_POL(extack, nla, pt,' 'policy error path'
check lib/nlattr.c '"bytes leftover after parsing attributes");' 'trailing bytes msg'
check lib/nlattr.c 'ssize_t nla_strscpy(char *dst, const struct nlattr *nla, size_t dstsize)' 'nla_strscpy'
check lib/nlattr.c 'char *nla_strdup(const struct nlattr *nla, gfp_t flags)' 'nla_strdup'
check lib/nlattr.c 'int nla_memcpy(void *dest, const struct nlattr *src, int count)' 'nla_memcpy'
check lib/nlattr.c 'int nla_memcmp(const struct nlattr *nla, const void *data,' 'nla_memcmp'
check lib/nlattr.c 'int nla_strcmp(const struct nlattr *nla, const char *str)' 'nla_strcmp'
check lib/nlattr.c 'nla_policy_len(const struct nla_policy *p, int n)' 'policy len'
check lib/nlattr.c 'int __nla_parse(struct nlattr **tb, int maxtype,' '__nla_parse'
check lib/nlattr.c 'struct nlattr *nla_find(const struct nlattr *head, int len, int attrtype)' 'nla_find'
check include/uapi/linux/netlink.h '#define NLA_HDRLEN		((int) NLA_ALIGN(sizeof(struct nlattr)))' 'NLA_HDRLEN'
check include/uapi/linux/netlink.h '#define NLA_F_NESTED		(1 << 15)' 'NLA_F_NESTED'
check include/uapi/linux/netlink.h 'NLA_TYPE_MASK' 'NLA_TYPE_MASK define'
check include/net/netlink.h 'int __nla_parse(struct nlattr **tb, int maxtype, const struct nlattr *head,' 'netlink.h __nla_parse proto'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
