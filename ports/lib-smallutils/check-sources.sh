#!/bin/sh
# Sentinel drift detection for the lib-smallutils bundle extraction.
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
check include/linux/bsearch.h 'pivot = base + (num >> 1) * size;' 'bsearch pivot'
check include/linux/bsearch.h 'num >>= 1;' 'bsearch halving'
check lib/bcd.c 'return (val & 0x0f) + (val >> 4) * 10;' 'bcd2bin'
check lib/bcd.c 'const unsigned int t = (val * 103) >> 10;' 'bin2bcd mul trick'
check lib/bitrev.c '0x0e, 0x8e, 0x4e, 0xce, 0x2e, 0xae, 0x6e, 0xee,' 'byte_rev_table row'
check include/asm-generic/bitops/__bitrev.h 'return (generic___bitrev8(x & 0xff) << 8) | generic___bitrev8(x >> 8);' 'bitrev16 compose'
check lib/base64.c 'ac = src[0] << 16 | src[1] << 8 | src[2];' 'b64 encode accumulate'
check lib/base64.c 'if (unlikely(val < 0)) {' 'b64 decode sign detection'
check lib/base64.c 'if (val & 0x800003ff)' 'b64 len2 low-bit mask'
check lib/base64.c 'srclen = s[2] ==' 'b64 pad tail'
check lib/base64.c 'BASE64_REV_INIT(ch_62, ch_63)' 'rev map macro'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
