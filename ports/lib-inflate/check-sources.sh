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
D=lib/zlib_inflate
check $D/inflate.c 'int zlib_inflate(z_streamp strm, int flush)' 'inflate entry'
check $D/inflate.c 'state->mode = HEAD;' 'reset mode'
check $D/inflate.c 'if (state->wrap) {' 'header check gate'
check $D/inflate.c 'state->dmax = 1U << len;' 'window bits -> dmax'
check $D/inflate.c 'if (state->nlen > 286 || state->ndist > 30)' 'too many symbols'
check $D/inflate.c 'state->offset > state->whave + out - left' 'distance too far'
check $D/inflate.c 'if (copy >= state->wsize)' 'updatewindow wrap'
check $D/inflate.c 'if (((in == 0 && out == 0) || flush == Z_FINISH) && ret == Z_OK)' 'buf error'
check $D/inflate.c 'int zlib_inflateIncomp(z_stream *z)' 'Incomp'
check $D/inflate.c 'state->mode != TYPE && state->mode != HEAD' 'Incomp mode gate'
check $D/inflate.c 'if (flush == Z_PACKET_FLUSH && ret == Z_OK' 'sync packet'
check $D/inftrees.h '#define ENOUGH 2048' 'ENOUGH'
check $D/inftrees.c 'this.op = (unsigned char)(extra[work[sym]]);' 'incomplete op'
check $D/inftrees.c 'this.op = (unsigned char)(32 + 64);         /* end of block */' 'end of block op'
check $D/inftrees.c 'if (type == LENS && used >= ENOUGH - MAXD)' 'ENOUGH bound'
check $D/inffast.c 'do {' 'inffast loop'
check $D/inffast.c 'if (op == 0)' 'literal'
check $D/inffast.c 'strm->msg = (char *)"invalid distance code";' 'invalid distance msg'
check $D/infutil.c 'rc = sz - strm->avail_out;' 'blob return'
check $D/infutil.c 'zlib_inflateInit2(strm, -MAX_WBITS)' 'blob raw init'
check $D/inffixed.h 'static const code lenfix[512]' 'lenfix'
check $D/inffixed.h 'static const code distfix[32]' 'distfix'
check include/linux/zlib.h 'extern int zlib_inflateInit2(z_streamp strm, int  windowBits);' 'init2 decl'
check include/linux/zlib.h 'extern int zlib_inflateIncomp (z_stream *strm);' 'Incomp decl'
check include/linux/zlib.h 'extern int zlib_inflate_blob(void *dst, unsigned dst_sz, const void *src, unsigned src_sz);' 'blob decl'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
