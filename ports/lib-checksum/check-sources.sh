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
check lib/checksum.c 'odd = 1 & (unsigned long) buff;' 'odd alignment detection'
check lib/checksum.c 'result += (*buff << 8);' 'leading odd byte high position'
check lib/checksum.c 'if (2 & (unsigned long) buff) {' 'u16 alignment step'
check lib/checksum.c 'const unsigned char *end = buff + ((unsigned)len & ~3);' 'word loop bound'
check lib/checksum.c 'result += carry;' 'deferred carry add'
check lib/checksum.c 'carry = (w > result);' 'carry after updated result'
check lib/checksum.c 'result = (result & 0xffff) + (result >> 16);' 'word-loop fold'
check lib/checksum.c 'result = csum_from32to16(result);' 'final fold'
check lib/checksum.c 'result = ((result >> 8) & 0xff) | ((result & 0xff) << 8);' 'odd byte swap'
check lib/checksum.c 'return (__force __sum16)~do_csum(iph, ihl*4);' 'ip_fast_csum complement'
check lib/checksum.c 'result += sum;' 'csum_partial add running sum'
check lib/checksum.c 'if (sum > result)' 'csum_partial carry detect'
check lib/checksum.c 'x = (x & 0xffffffff) + (x >> 32);' 'from64to32 fold step'
check lib/checksum.c 's += (proto + len) << 8;' 'pseudo-header proto+len (LE)'
check include/net/checksum.h 'sum += (sum >> 16) | (sum << 16);' 'csum_from32to16 OR trick'
check include/net/checksum.h 'return (unsigned short)(sum >> 16);' 'csum_from32to16 return'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
