/* Invariant selftest — independent of digest parity */
#include <stdio.h>
#include <stdint.h>
#include <errno.h>
#include "errseq_core.c"
static int fails = 0;
#define CHK(c) do{ if(!(c)){ printf("FAIL %d: %s\n", __LINE__, #c); fails++; } }while(0)

int main(void){
    /* 1. fresh cell: check reports error once SEEN sampled */
    errseq_t e = 0;
    errseq_set(&e, -EIO);            /* EIO=5 */
    CHK(e & ERRNO_MASK);
    CHK(!(e & ERRSEQ_SEEN));
    CHK(errseq_sample(&e) == 0);     /* unseen -> sample 0 */
    /* 2. check vs sample=0 reports error; check_and_advance returns err and marks SEEN */
    CHK(errseq_check(&e, 0) == -EIO);
    errseq_t since = 0;
    CHK(errseq_check_and_advance(&e, &since) == -EIO);
    CHK(e & ERRSEQ_SEEN);
    CHK(since == e);                 /* since advanced to SEEN-marked value */
    /* 3. same error again while SEEN -> counter increments */
    errseq_t before = e;
    errseq_set(&e, -EIO);
    CHK((e & ERRNO_MASK) == EIO);
    CHK((e & ~(ERRNO_MASK|ERRSEQ_SEEN)) == (before & ~(ERRNO_MASK|ERRSEQ_SEEN)) + ERRSEQ_CTR_INC);
    /* upstream: new = (old & ~(ERRNO_MASK|ERRSEQ_SEEN)) | -err — SEEN cleared; CTR bumped */
    CHK(!(e & ERRSEQ_SEEN));
    /* 4. new error overwrites errno bits; unseen check vs old since reports NEW err */
    since = e;
    errseq_set(&e, -ENOMEM);         /* ENOMEM=12 */
    CHK(errseq_check(&e, since) == -ENOMEM);
    CHK(errseq_check_and_advance(&e, &since) == -ENOMEM);
    /* 5. steady-state: check vs current returns 0 */
    CHK(errseq_check(&e, e) == 0);
    /* 6. err=0 and >MAX_ERRNO are WARN-rejected no-ops */
    errseq_t pre = e;
    errseq_set(&e, 0);
    CHK(e == pre && es_warn); es_warn = 0;
    errseq_set(&e, -5000);           /* 5000 > MAX_ERRNO */
    CHK(e == pre && es_warn); es_warn = 0;
    errseq_set(&e, -4095);           /* boundary accepted */
    CHK((e & ERRNO_MASK) == 4095);
    /* 7. sample on unseen returns 0 even with error present */
    CHK(errseq_sample(&e) == 0);
    errseq_check_and_advance(&e, &since);
    CHK(errseq_sample(&e) == e);     /* seen -> returns raw value */
    /* 8. counter distinguishes two unseen-set rounds */
    e = 0;
    errseq_set(&e, -1);
    since = 0;
    errseq_check_and_advance(&e, &since);   /* marks SEEN, since=e1 */
    errseq_set(&e, -2);                     /* SEEN cleared, ctr+1 */
    CHK(errseq_check(&e, since) == -2);
    errseq_check_and_advance(&e, &since);
    errseq_set(&e, -3);
    CHK(errseq_check(&e, since) == -3);
    CHK((e >> 13) == 2);                    /* counter field = 2 sets-after-seen */
    printf(fails ? "selftest: %d FAIL\n" : "selftest: PASS\n", fails);
    return fails;
}
