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
check lib/glob.c 'char const *back_pat = NULL, *back_str = NULL;' 'single-level backtrack state'
check lib/glob.c "unsigned char c = (str_end && str >= str_end) ? '\\0' : *str;" 'length-bounded read'
check lib/glob.c "if (*pat == '\\0')	/* Optimize trailing * case */" 'trailing-star optimization'
check lib/glob.c 'back_str = --str;	/* Allow zero-length match */' 'zero-length star match'
check lib/glob.c "bool match = false, inverted = (*pat == '!');" 'class inversion by !'
check lib/glob.c "if (class[0] == '-' && class[1] != ']') {" 'range span detection'
check lib/glob.c 'if (a <= c && c <= b)' 'span membership test'
check lib/glob.c "} while ((a = *class++) != ']');" 'class terminator'
check lib/glob.c 'if (match == inverted)' 'class fail -> backtrack'
check lib/glob.c 'pat = class;' 'class consumes pattern'
check lib/glob.c 'd = *pat++;' 'escape consumes next byte'
check lib/glob.c "if (c == '\\0' || !back_pat)" 'backtrack exhaustion'
check lib/glob.c 'pat = back_pat;' 'retry from last star'
check lib/glob.c 'str = ++back_str;' 'one character later in str'
check lib/glob.c 'return glob_match_str(pat, str, str + len);' 'match_len bound'
check include/linux/glob.h 'bool __pure glob_match(char const *pat, char const *str);' 'API declaration'
check include/linux/glob.h 'bool __pure glob_match_len(char const *pat, char const *str, size_t len);' 'match_len API'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
