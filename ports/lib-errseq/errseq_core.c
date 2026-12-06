/* Extraction: lib/errseq.c — error-sequence counter.
 * cmpxchg collapses to a direct store in the single-threaded harness;
 * the retry loop can't trigger. ERRSEQ_SHIFT = ilog2(4095)+1 = 12. */
#ifndef ERRSEQ_CORE_C
#define ERRSEQ_CORE_C
#include <stdint.h>
typedef uint32_t errseq_t;
#define MAX_ERRNO      4095
#define ERRSEQ_SHIFT   12
#define ERRSEQ_SEEN    (1 << ERRSEQ_SHIFT)
#define ERRNO_MASK     (ERRSEQ_SEEN - 1)
#define ERRSEQ_CTR_INC (1 << (ERRSEQ_SHIFT + 1))

/* verbatim shape; WARN->0 keeps the error path reachable */
static int es_warn = 0;
static errseq_t errseq_set(errseq_t *eseq, int err) {
    errseq_t cur, old = *eseq;
    if ((err == 0 || (unsigned int)-err > MAX_ERRNO)) { es_warn = 1; return old; }
    for (;;) {
        errseq_t new;
        new = (old & ~(ERRNO_MASK | ERRSEQ_SEEN)) | (errseq_t)-err;
        if (old & ERRSEQ_SEEN)
            new += ERRSEQ_CTR_INC;
        if (new == old) { cur = new; break; }
        cur = *eseq; *eseq = new;      /* collapsed cmpxchg */
        break;
    }
    return cur;
}
static errseq_t errseq_sample(errseq_t *eseq) {
    errseq_t old = *eseq;
    if (!(old & ERRSEQ_SEEN))
        old = 0;
    return old;
}
static int errseq_check(errseq_t *eseq, errseq_t since) {
    errseq_t cur = *eseq;
    if (cur == since)
        return 0;
    return -(int)(cur & ERRNO_MASK);
}
static int errseq_check_and_advance(errseq_t *eseq, errseq_t *since) {
    int err = 0;
    errseq_t old, new;
    old = *eseq;
    while (old != *since) {
        new = old | ERRSEQ_SEEN;
        if (new != old) {
            errseq_t cur = *eseq; *eseq = new;   /* collapsed cmpxchg */
            (void)cur;
        }
        *since = new;
        err = -(int)(new & ERRNO_MASK);
        break;
    }
    return err;
}
#endif
