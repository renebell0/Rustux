#include <stdint.h>
#include "errseq_core.c"
static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

/* generic op interpreter: sel picks an op mix over up to 4 errseq cells.
 * ops: 0=set(err) 1=sample 2=check 3=check_and_advance */
int64_t wrap_errseq(int64_t sel, int64_t n, int64_t seed, int64_t cellmask) {
    errseq_t cells[4] = {0,0,0,0};
    errseq_t since[4] = {0,0,0,0};
    int32_t errs[8];
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1;
    int ncells = 1 + (int)(cellmask & 3);
    int nn = (int)(n < 0 ? -(n % 128) : n % 128);
    for (int i = 0; i < 8; i++)
        errs[i] = (int32_t)(xr() % 4100);           /* includes >MAX_ERRNO & 0 occasionally */
    errs[7] = (int32_t)(sel & 3) ? 0 : (int32_t)(xr() % 4100); /* sel 0 forces a 0 error */
    mix(sel); mix(ncells); mix(nn);
    for (int i = 0; i < nn; i++) {
        int c = (int)(xr() % (uint32_t)ncells);
        int op = (int)(xr() % 5);
        switch (op) {
        case 0: case 4: {                        /* set twice as likely */
            int e = errs[xr() & 7];
            mix((uint64_t)errseq_set(&cells[c], e));
            mix(es_warn); es_warn = 0;
            mix(cells[c]); break; }
        case 1:
            since[c] = errseq_sample(&cells[c]);
            mix(since[c]); break;
        case 2:
            mix((uint32_t)errseq_check(&cells[c], since[c])); break;
        case 3:
            mix((uint32_t)errseq_check_and_advance(&cells[c], &since[c]));
            mix(since[c]); mix(cells[c]); break;
        }
    }
    for (int c = 0; c < ncells; c++) { mix(cells[c]); mix(since[c]); }
    return (int64_t)D;
}
