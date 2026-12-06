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
check lib/errname.c '#define E(err) [err + BUILD_BUG_ON_ZERO(err <= 0 || err > 300)] = "-" #err' 'names_0 E() macro'
check lib/errname.c '#define E(err) [err - 512 + BUILD_BUG_ON_ZERO(err < 512 || err > 550)] = "-" #err' 'names_512 E() macro'
check lib/errname.c 'static_assert(EAGAIN == EWOULDBLOCK); /* everywhere */' 'EAGAIN alias assert'
check lib/errname.c 'if (err < ARRAY_SIZE(names_0))' 'names_0 lookup bound'
check lib/errname.c 'if (err >= 512 && err - 512 < ARRAY_SIZE(names_512))' 'names_512 lookup bound'
check lib/errname.c 'if (IS_ENABLED(CONFIG_MIPS) && err == EDQUOT) /* 1133 */' 'MIPS EDQUOT special case'
check lib/errname.c 'const char *name = __errname(abs(err));' 'abs before lookup'
check lib/errname.c 'return err > 0 ? name + 1 : name;' 'sign strips dash'
check lib/errname.c 'E(ERESTARTSYS),' '512-table first entry'
check lib/errname.c 'E(ERECALLCONFLICT),' '512-table last entry'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
