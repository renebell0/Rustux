/* Harness for lib-rwsem: FNV-1a digest over count, queue shape, waiter
 * flags, blocked states. Directed scenarios + xorshift fuzz. NO main()
 * here — see digestprint.c (record excludes files with main). */
#include <stdint.h>
#include <stdio.h>
#include "rwsem_core.c"

/* ownership tracking (harness-level, upstream doesn't track readers) */
static int rdcount[RTASKS+1];
static int wrowner;

static uint64_t H = 1469598103934665603ULL;
static void mix(uint64_t x) {
    for (int i = 0; i < 8; i++) {
        H ^= (x >> (i * 8)) & 0xff;
        H *= 1099511628211ULL;
    }
}

static void digest_state(void) {
    mix((uint64_t)RS.count);
    mix(RS.reader_owned_hint);
    mix(RS.first_waiter ? RS.first_waiter->task : 0);
    int nq = 0;
    if (RS.first_waiter) {
        rwaiter_t *p = RS.first_waiter;
        do {
            mix(p->task);
            mix(p->type);
            mix(p->handoff_set);
            nq++;
            p = p->next;
        } while (p != RS.first_waiter && nq < 10);
    }
    mix(nq);
    for (int t = 1; t <= RTASKS; t++) {
        mix(RS.blocked[t]);
        mix(rdcount[t]);
    }
    mix(wrowner);
    mix((uint64_t)RS.jiffies);
}

static void op_rdlock(int t) {
    if (RS.blocked[t]) { mix(0x95); mix(t); digest_state(); return; }
    int r = rwsem_down_read(&RS, t);
    if (r == 1) rdcount[t]++;
    mix(0x10); mix(t); mix(r); digest_state();
}
static void op_wrlock(int t) {
    if (wrowner == t || RS.blocked[t]) { mix(0x99); mix(t); digest_state(); return; } /* no recursion */
    int r = rwsem_down_write(&RS, t);
    if (r == 1) wrowner = t;
    mix(0x20); mix(t); mix(r); digest_state();
}
static void op_upread(int t) {
    if (rdcount[t] <= 0) { mix(0x98); digest_state(); return; }
    rdcount[t]--;
    int r = rwsem_up_read(&RS);
    mix(0x30); mix(t); mix(r); digest_state();
    /* readers woken by mark_wake are granted: reflect into rdcount */
    for (int i = 0; i < nwq; i++) {
        int wt = wq[i];
        if (wt >= 1 && wt <= RTASKS && RS.w[wt-1].type == RWSEM_WAITING_FOR_READ)
            rdcount[wt]++;
    }
}
static void op_upwrite(int t) {
    if (wrowner != t) { mix(0x97); digest_state(); return; }
    wrowner = 0;
    int r = rwsem_up_write(&RS);
    mix(0x40); mix(t); mix(r); digest_state();
    for (int i = 0; i < nwq; i++) {
        int wt = wq[i];
        if (wt >= 1 && wt <= RTASKS && RS.w[wt-1].type == RWSEM_WAITING_FOR_READ)
            rdcount[wt]++;
    }
}
static void op_downgrade(int t) {
    if (wrowner != t) { mix(0x96); digest_state(); return; }
    wrowner = 0;
    rdcount[t]++;
    rwsem_downgrade_write(&RS);
    mix(0x50); mix(t); digest_state();
    for (int i = 0; i < nwq; i++) {
        int wt = wq[i];
        if (wt >= 1 && wt <= RTASKS && RS.w[wt-1].type == RWSEM_WAITING_FOR_READ)
            rdcount[wt]++;
    }
}
static void op_wrwake(int t) {
    int r = rwsem_wr_wake_iter(&RS, t);
    if (r == 1) wrowner = t;
    mix(0x60); mix(t); mix((uint64_t)(r < 0 ? 99 : r)); digest_state();
}
static void op_tick(int n) {
    RS.jiffies += n;
    mix(0x70); mix(n); digest_state();
}
static void op_rt(int t) {
    RS.rt_task[t] = !RS.rt_task[t];
    mix(0x80); mix(t); digest_state();
}
static void op_abort(int t) {
    rwaiter_t *w = &RS.w[t - 1];
    int r = -1;
    if (RS.blocked[t]) {
        r = 0;
        rwsem_del_wake_waiter(&RS, w);
        RS.blocked[t] = 0;
    }
    mix(0x90); mix(t); mix((uint64_t)(r < 0 ? 99 : r)); digest_state();
}

/* ---- directed scenarios ---- */

static uint64_t Hstart(void) {
    H = 1469598103934665603ULL;
    rwsem_reset();
    wrowner = 0;
    for (int i = 0; i <= RTASKS; i++) rdcount[i] = 0;
    mix(0xdead0000);
    return H;
}

static void s_rdmulti(void) {
    op_rdlock(1); op_rdlock(2); op_rdlock(3);
    op_upread(1); op_upread(2); op_upread(3);
}
static void s_wrexcl(void) {
    op_wrlock(1); op_rdlock(2); /* blocked: writer held */
    op_upwrite(1);             /* wakes reader batch */
    op_upread(2);
}
static void s_phasefair(void) {
    /* readers batch-wake past each other but not past writers */
    op_wrlock(1);
    op_rdlock(2); op_rdlock(3); op_wrlock(4); op_rdlock(5);
    op_upwrite(1);  /* wake: readers 2,3 AND 5 all granted (skip writer 4) */
    op_upread(2); op_upread(3); op_upread(5);
    op_wrwake(4);   /* writer now acquires */
    op_upwrite(4);
}
static void s_rdstream(void) {
    /* reader fastpath streams past queued writer: starvation dynamic */
    op_rdlock(1);
    op_wrlock(2);   /* blocked behind reader */
    op_rdlock(3);   /* fastpath: barges despite queued writer! */
    op_rdlock(4);
    op_upread(1); op_upread(3); op_upread(4);
    op_wrwake(2);
    op_upwrite(2);
}
static void s_handoffdemand(void) {
    /* writer waits past timeout: demands handoff, reader stream stops */
    op_rdlock(1);
    op_wrlock(2);
    op_rdlock(3);   /* barge before timeout */
    op_tick(5);     /* past RWSEM_WAIT_TIMEOUT */
    op_wrwake(2);   /* sets HANDOFF (first waiter, timed out) */
    op_rdlock(4);   /* now blocked: handoff bit blocks steal/fastpath */
    op_upread(1); op_upread(3);
    op_wrwake(2);   /* acquires with handoff honored */
    op_upwrite(2);  /* wakes readers */
    op_upread(4);
}
static void s_handoffhonor(void) {
    /* handoff set by first writer: second writer cannot steal */
    op_rdlock(1);
    op_wrlock(2); op_wrlock(3);
    op_tick(5);
    op_wrwake(2);   /* first sets handoff */
    op_upread(1);
    op_wrwake(3);   /* must NOT acquire: honors first's handoff */
    op_wrwake(2);   /* first acquires */
    op_upwrite(2);
    op_wrwake(3);
    op_upwrite(3);
}
static void s_downgrade(void) {
    op_wrlock(1);
    op_rdlock(2); op_rdlock(3);
    op_downgrade(1);  /* writer becomes reader, wakes reader batch */
    op_upread(1); op_upread(2); op_upread(3);
}
static void s_wrsteal(void) {
    /* unqueued writer steal: no lock bits, no handoff — barges queue */
    op_rdlock(1);
    op_rdlock(2);
    op_upread(1); op_upread(2);
    op_wrlock(3);   /* lock free: immediate */
    op_upwrite(3);
}
static void s_abortwr(void) {
    op_rdlock(1);
    op_wrlock(2); op_wrlock(3);
    op_abort(3);     /* tail writer aborts */
    op_upread(1);
    op_wrwake(2);
    op_upwrite(2);
}
static void s_abortrd(void) {
    op_wrlock(1);
    op_rdlock(2); op_rdlock(3);
    op_abort(2);     /* head reader aborts: relink */
    op_upwrite(1);
    op_upread(3);
}
static void s_emptyqread(void) {
    /* empty-queue reader slowpath exit: writer bit race resolution */
    op_rdlock(1); op_upread(1);
    op_wrlock(1); op_upwrite(1);
    op_rdlock(2); op_upread(2);
}
static void s_rtwriter(void) {
    /* rt writer demands handoff immediately, no timeout needed */
    op_rdlock(1);
    op_rt(2);
    op_wrlock(2);
    op_wrwake(2);   /* rt: sets handoff without timeout */
    op_upread(1);
    op_wrwake(2);
    op_upwrite(2);
}
static void s_fuzz(void);

static void (*directed[])(void) = {
    s_rdmulti, s_wrexcl, s_phasefair, s_rdstream, s_handoffdemand,
    s_handoffhonor, s_downgrade, s_wrsteal, s_abortwr, s_abortrd,
    s_emptyqread, s_rtwriter, s_fuzz
};

uint64_t wrap_rwsem_directed(int64_t seed, int64_t nops_i, int64_t seed2) {
    (void)seed; (void)nops_i;
    int n = (int)(sizeof(directed) / sizeof(directed[0]));
    int i = (int)(seed2 % n);
    if (i < 0) i += n;
    Hstart();
    directed[i]();
    return H;
}

static uint64_t xs;
static uint64_t xorshift(void) {
    xs ^= xs << 13; xs ^= xs >> 7; xs ^= xs << 17;
    return xs;
}

static void validate_ring(int opnum) {
    if (!RS.first_waiter) {
        for (int i = 0; i < RTASKS; i++)
            if (RS.w[i].linked)
                printf("CORRUPT op%d: first_waiter NULL but slot %d linked\n", opnum, i+1);
        return;
    }
    rwaiter_t *p = RS.first_waiter;
    int n = 0;
    do {
        if (!p->linked) printf("CORRUPT op%d: unlinked node %d in ring\n", opnum, p->task);
        if (!p->next->linked) { printf("CORRUPT op%d: node %d next %d unlinked\n", opnum, p->task, p->next->task); return; }
        p = p->next;
        n++;
    } while (p != RS.first_waiter && n < 10);
    if (n >= 10) printf("CORRUPT op%d: ring does not close\n", opnum);
}

static void fuzz_run(int nops) {
    for (int i = 0; i < nops; i++) {
        uint64_t r = xorshift();
        int t = 1 + (r % 5);
        switch ((r >> 8) % 8) {
        case 0: case 1: op_rdlock(t); break;
        case 2: op_wrlock(t); break;
        case 3: op_upread(t); break;
        case 4: op_upwrite(t); break;
        case 5: op_wrwake(t); break;
        case 6: op_tick(1 + (r >> 16) % 6); break;
        case 7: op_abort(t); break;
        }
    }
}

static void s_fuzz(void) {
    xs = 0x9e3779b97f4a7c15ULL;
    fuzz_run(400);
}

static uint64_t fuzz_one(uint64_t seed, int nops) {
    Hstart();
    xs = seed ? seed : 1;
    fuzz_run(nops);
    return H;
}

uint64_t wrap_rwsem_fuzz(int64_t seed, int64_t nops_i, int64_t seed2) {
    int n1 = (int)((nops_i & 0xff) + 40);
    int n2 = (int)(((nops_i >> 8) & 0xff) + 40);
    uint64_t a = fuzz_one((uint64_t)seed, n1);
    uint64_t b = fuzz_one((uint64_t)seed2, n2);
    return a ^ (b * 0x9E3779B97F4A7C15ULL);
}
