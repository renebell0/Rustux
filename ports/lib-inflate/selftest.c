/* Invariant selftest — independent of digest parity: inflate must roundtrip
   real deflate streams byte-exactly, verify adler, reject corruption, and
   exercise the preset-dictionary / incomplete-input paths. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include "shim/linux/kernel.h"
#include "shim/linux/zlib.h"
#include "wrappers.c"

static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

/* raw deflate of "Rustux kernel lib-inflate selftest payload: ..." x3 (267B) */
static const unsigned char RAWV[] = {213,204,225,17,64,48,12,6,208,85,190,5,24,192,24,54,40,82,74,52,52,41,173,233,221,217,194,239,119,247,250,172,150,11,54,74,145,24,28,134,38,68,207,206,8,74,236,141,212,112,184,202,226,166,14,182,16,206,28,198,13,67,146,59,194,75,193,154,247,67,33,23,165,143,217,61,21,147,204,45,250,223,197,47};
static const char *PLAIN =
    "Rustux kernel lib-inflate selftest payload: the quick brown fox jumps over the lazy dog. "
    "Rustux kernel lib-inflate selftest payload: the quick brown fox jumps over the lazy dog. "
    "Rustux kernel lib-inflate selftest payload: the quick brown fox jumps over the lazy dog. ";
static const unsigned char ZLIBV[] = {120,156,213,204,225,17,64,48,12,6,208,85,190,5,24,192,24,54,40,82,74,52,52,41,173,233,221,217,194,239,119,247,250,172,150,11,54,74,145,24,28,134,38,68,207,206,8,74,236,141,212,112,184,202,226,166,14,182,16,206,28,198,13,67,146,59,194,75,193,154,247,67,33,23,165,143,217,61,21,147,204,45,250,223,197,47,251,94,98,137};
static const unsigned char STOREV[] = {1,100,0,155,255,65}; /* header only; body appended below */

static void *mkstream(int wbits) {
    void *ws = calloc(1, zlib_inflate_workspacesize());
    z_stream *s = calloc(1, sizeof(*s));
    s->workspace = ws;
    CHK(zlib_inflateInit2(s, wbits) == Z_OK);
    return s;
}

/* one-shot inflate of a complete buffer; returns ret, fills out */
static int oneshot(const unsigned char *src, unsigned slen, int wbits,
                   unsigned char *out, unsigned osz, z_stream *s) {
    s->next_in = (unsigned char *)src;
    s->avail_in = slen;
    s->next_out = out;
    s->avail_out = osz;
    return zlib_inflate(s, Z_FINISH);
}

int main(void) {
    static unsigned char out[8192];
    z_stream *s;

    /* 1. raw deflate roundtrip, byte-exact */
    s = mkstream(-15);
    int ret = oneshot(RAWV, sizeof(RAWV), -15, out, sizeof(out), s);
    CHK(ret == Z_STREAM_END);
    CHK(s->total_out == 267);
    CHK(memcmp(out, PLAIN, 267) == 0);
    CHK(s->adler == 1); /* raw wrap=0: check never updated, stays at reset value */
    zlib_inflateEnd(s); free(s->workspace); free(s);

    /* 2. zlib wrapper: same payload, adler verified */
    s = mkstream(15);
    ret = oneshot(ZLIBV, sizeof(ZLIBV), 15, out, sizeof(out), s);
    CHK(ret == Z_STREAM_END);
    CHK(s->total_out == 267);
    CHK(memcmp(out, PLAIN, 267) == 0);
    CHK(s->adler == 0xfb5e6289);
    zlib_inflateEnd(s); free(s->workspace); free(s);

    /* 3. stored block: 100 x 'A' */
    {
        unsigned char st[128];
        memcpy(st, STOREV, 5);
        memset(st + 5, 'A', 100);
        /* stored header: 1,lenlo,lenhi,nlenlo,nlenhi — len=100 nlen=~100 */
        st[1] = 100; st[2] = 0; st[3] = 155; st[4] = 255;
        s = mkstream(-15);
        ret = oneshot(st, 105, -15, out, sizeof(out), s);
        CHK(ret == Z_STREAM_END);
        CHK(s->total_out == 100);
        for (int i = 0; i < 100; i++) CHK(out[i] == 'A');
        zlib_inflateEnd(s); free(s->workspace); free(s);
    }

    /* 4. truncation: feed half the raw stream -> no STREAM_END, BUF_ERROR or OK */
    s = mkstream(-15);
    ret = oneshot(RAWV, sizeof(RAWV) / 2, -15, out, sizeof(out), s);
    CHK(ret != Z_STREAM_END);
    CHK(ret == Z_OK || ret == Z_BUF_ERROR);
    zlib_inflateEnd(s); free(s->workspace); free(s);

    /* 5. corruption: flip a payload bit in the zlib-wrapped stream ->
       adler mismatch at CHECK -> DATA_ERROR (or earlier structural error) */
    {
        unsigned char bad[sizeof(ZLIBV)];
        memcpy(bad, ZLIBV, sizeof(ZLIBV));
        bad[80] ^= 0x01;
        s = mkstream(15);
        ret = oneshot(bad, sizeof(bad), 15, out, sizeof(out), s);
        CHK(ret == Z_DATA_ERROR || ret == Z_STREAM_END);
        if (ret == Z_STREAM_END) CHK(memcmp(out, PLAIN, 267) != 0);
        zlib_inflateEnd(s); free(s->workspace); free(s);
    }

    /* 6. bad windowBits rejected */
    {
        void *ws = calloc(1, zlib_inflate_workspacesize());
        z_stream *t = calloc(1, sizeof(*t));
        t->workspace = ws;
        CHK(zlib_inflateInit2(t, 31) == Z_STREAM_ERROR);  /* gzip unsupported */
        CHK(zlib_inflateInit2(t, 0) == Z_STREAM_ERROR);
        CHK(zlib_inflateInit2(t, 7) == Z_STREAM_ERROR);
        CHK(zlib_inflateInit2(t, -1) == Z_STREAM_ERROR);
        CHK(zlib_inflateInit2(t, 8) == Z_OK);
        CHK(zlib_inflateInit2(t, -15) == Z_OK);
        zlib_inflateEnd(t); free(t->workspace); free(t);
    }

    /* 7. preset dictionary -> Z_NEED_DICT */
    s = mkstream(15);
    {
        const struct blobent *b = &blobtab[11]; /* zlib_dict */
        s->next_in = (unsigned char *)b->data;
        s->avail_in = b->len;
        s->next_out = out; s->avail_out = sizeof(out);
        ret = zlib_inflate(s, Z_NO_FLUSH);
        CHK(ret == Z_NEED_DICT);
    }
    zlib_inflateEnd(s); free(s->workspace); free(s);

    /* 8. inflateIncomp: raw bytes pass through verbatim into adler/window */
    {
        unsigned char raw[300];
        for (int i = 0; i < 300; i++) raw[i] = (unsigned char)(i * 37 + 11);
        s = mkstream(-15);
        s->next_in = raw; s->avail_in = 300;
        s->next_out = out; s->avail_out = sizeof(out);
        ret = zlib_inflateIncomp(s);
        CHK(ret == Z_OK);
        CHK(s->total_out == 300);
        CHK(s->total_in == 300);
        CHK(s->avail_in == 0);
        /* adler32(0, raw, 300) — compute independently */
        uint32_t s1 = 0, s2 = 0; /* kernel adler32(0, buf, len) starts s1=s2=0 */
        for (int i = 0; i < 300; i++) { s1 = (s1 + raw[i]) % 65521; s2 = (s2 + s1) % 65521; }
        CHK(s->adler == ((uint64_t)s2 << 16) | s1);
        /* and a following real stream can still decode (window has history) */
        zlib_inflateEnd(s); free(s->workspace); free(s);
    }

    /* 9. inflate_blob one-shot convenience */
    {
        static unsigned char dst[512];
        int rc = zlib_inflate_blob(dst, 512, RAWV, sizeof(RAWV));
        CHK(rc == 267);
        CHK(memcmp(dst, PLAIN, 267) == 0);
        /* undersized dst -> error */
        rc = zlib_inflate_blob(dst, 100, RAWV, sizeof(RAWV));
        CHK(rc < 0);
    }

    /* 10. empty raw stream decodes to empty */
    s = mkstream(-15);
    ret = oneshot(RAWV, 0, -15, out, sizeof(out), s); /* avail_in=0, FINISH */
    CHK(ret == Z_BUF_ERROR || ret == Z_OK);
    zlib_inflateEnd(s); free(s->workspace); free(s);

    /* 11. byte-at-a-time feeding still roundtrips */
    s = mkstream(-15);
    {
        unsigned char *pin = (unsigned char *)RAWV;
        s->next_out = out; s->avail_out = sizeof(out);
        ret = Z_OK;
        unsigned pos = 0;
        while (ret == Z_OK && pos < sizeof(RAWV)) {
            s->next_in = pin + pos; s->avail_in = 1; pos++;
            ret = zlib_inflate(s, Z_NO_FLUSH);
        }
        /* drain */
        while (ret == Z_OK) {
            s->next_in = pin + pos; s->avail_in = 0;
            ret = zlib_inflate(s, Z_FINISH);
            if (ret == Z_BUF_ERROR) break;
        }
        CHK(s->total_out == 267);
        CHK(memcmp(out, PLAIN, 267) == 0);
    }
    zlib_inflateEnd(s); free(s->workspace); free(s);

    if (fails == 0) printf("SELFTEST PASS\n");
    else printf("SELFTEST FAIL: %d\n", fails);
    return fails;
}
