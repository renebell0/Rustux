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
check lib/cmdline.c 'if (*cur == '"'"'-'"'"')' 'get_option sign'
check lib/cmdline.c 'value = -simple_strtoull(++cur, str, 0);' 'negative path'
check lib/cmdline.c 'if (cur == *str)' 'no-digits return'
check lib/cmdline.c 'inc_counter = upper_range < *pint ? -1 : INT_MAX;' 'range overflow guard'
check lib/cmdline.c 'i += (range_nums - 1);' 'upper-number defer'
check lib/cmdline.c 'shl += 10;' 'memparse fallthrough'
check lib/cmdline.c 'ret = ULLONG_MAX;' 'shl overflow clamp'
check lib/cmdline.c 'if (**val == '"'"'"'"'"')' 'next_arg val quote strip'
check lib/cmdline.c 'return skip_spaces(args);' 'next_arg trailing spaces'
check lib/vsprintf.c 'cp = _parse_integer_fixup_radix(startp, &base);' 'strtoull radix'
check lib/kstrtox.c 'if (unlikely(res & (~0ull << 60)))' 'parse_integer overflow'
check lib/kstrtox.h 'KSTRTOX_OVERFLOW	(1U << 31)' 'overflow bit'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
