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
check lib/argv_split.c 'for (was_space = true; *str; str++)' 'count_argc loop'
check lib/argv_split.c 'was_space = true;' 'space tracks'
check lib/argv_split.c '*argv_str = 0;' 'in-place NUL overwrite'
check lib/argv_split.c '*argv++ = argv_str;' 'arg pointer record'
check lib/argv_split.c '*argv = NULL;' 'argv NULL terminate'
check lib/argv_split.c 'argv_str = kstrndup(str, KMALLOC_MAX_SIZE - 1, gfp);' 'kstrndup bound'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
