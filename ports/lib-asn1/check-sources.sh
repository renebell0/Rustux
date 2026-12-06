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
check lib/asn1_decoder.c 'static const unsigned char asn1_op_lengths[ASN1_OP__NR]' 'op-length table'
check lib/asn1_decoder.c 'static int asn1_find_indefinite_length(const unsigned char *data, size_t datalen,' 'indefinite length finder'
check lib/asn1_decoder.c 'if (unlikely(datalen - dp < 2)) {' 'overrun guard'
check lib/asn1_decoder.c 'if (tag == ASN1_EOC) {' 'EOC handling'
check lib/asn1_decoder.c 'if (unlikely((tag & 0x1f) == ASN1_LONG_TAG)) {' 'long tag skip'
check lib/asn1_decoder.c 'if (unlikely(len == ASN1_INDEFINITE_LENGTH)) {' 'indefinite length flag'
check lib/asn1_decoder.c 'if (unlikely(n > sizeof(len) - 1))' 'length_too_long bound'
check lib/asn1_decoder.c 'if (datalen > 65535)' 'EMSGSIZE cap'
check lib/asn1_decoder.c 'if ((op & ASN1_OP_MATCH__COND && flags & FLAG_MATCHED) ||' 'conditional skip'
check lib/asn1_decoder.c 'if (unlikely((tag & 0x1f) == ASN1_LONG_TAG))' 'long tag not supported'
check lib/asn1_decoder.c 'tmp = optag ^ tag;' 'tag match xor'
check lib/asn1_decoder.c 'if (op & ASN1_OP_MATCH__SKIP) {' 'skip on mismatch'
check lib/asn1_decoder.c 'cons_dp_stack[csp] = dp;' 'cons stack push'
check lib/asn1_decoder.c 'datalen = dp + len;' 'datalen narrowing'
check lib/asn1_decoder.c 'jump_stack[jsp++] = pc + asn1_op_lengths[op];' 'jump stack push'
check lib/asn1_decoder.c 'if (unlikely(jsp != 0 || csp != 0)) {' 'stacks-empty at COMPLETE'
check lib/asn1_decoder.c 'if (unlikely(csp <= 0))' 'cons underflow guard'
check lib/asn1_decoder.c 'if (data[dp++] != 0) {' 'EOC byte checks'
check lib/asn1_decoder.c 'if (dp < len && (op & ASN1_OP_END__OF)) {' 'OF repetition continue'
check lib/asn1_decoder.c 'if (dp != len)' 'cons length check'
check lib/asn1_decoder.c 'pc = jump_stack[--jsp];' 'RETURN pop'
check lib/asn1_decoder.c 'return -EBADMSG;' 'error return'
check include/linux/asn1_ber_bytecode.h '#define ASN1_OP_MATCH__SKIP		  0x01' 'op flag bits'
check include/linux/asn1_ber_bytecode.h '#define ASN1_OP__MATCHES_TAG ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP' 'matches-tag bound'
check include/linux/asn1.h '#define ASN1_CONS_BIT	0x20' 'CONS bit'
check include/linux/asn1.h '#define ASN1_INDEFINITE_LENGTH 0x80' 'indefinite length marker'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
