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
check lib/errseq.c '#define ERRSEQ_SEEN		(1 << ERRSEQ_SHIFT)' 'SEEN bit'
check lib/errseq.c 'new = (old & ~(ERRNO_MASK | ERRSEQ_SEEN)) | -err;' 'set: clear seen, store err'
check lib/errseq.c 'if (old & ERRSEQ_SEEN)' 'ctr bump only if seen'
check lib/errseq.c 'if (!(old & ERRSEQ_SEEN))' 'sample unseen -> 0'
check lib/errseq.c 'return -(cur & ERRNO_MASK);' 'check error extract'
check lib/errseq.c '*since = new;' 'advance stores SEEN-marked value'
check lib/errseq.c 'err = -(new & ERRNO_MASK);' 'advance error'
check include/linux/err.h '#define MAX_ERRNO	4095' 'errno bound'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
