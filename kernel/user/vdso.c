// Rustux vDSO — a prelinked shared object the kernel maps read-only+exec
// into every native task at exec/spawn and advertises via
// AT_SYSINFO_EHDR. The functions below read the per-task vvar page the
// kernel refreshes every timer tick — no syscalls, no libc, no globals.
//
// Semantics mirror sys_clock_gettime/sys_gettimeofday/sys_time/
// sys_getcpu/sys_clock_getres exactly: same clock-id sets, same
// realtime-vs-monotonic split, same EFAULT-on-bad-pointer contract.
// Like upstream's vDSO, pointer validation is a range check only —
// an unmapped-but-in-window target faults to SIGSEGV rather than
// returning EFAULT, which is the documented Linux behaviour.

typedef unsigned long u64;
typedef unsigned int u32;
typedef long i64;

// Must match user.rs VVAR_VA — the kernel-owned page carrying
// {tick, epoch_base} refreshed at 100 Hz.
#define VVAR_TICK   (*(volatile u64 *)0x7f8000100000UL)
#define VVAR_EPOCH  (*(volatile u64 *)0x7f8000100008UL)

// elf::USER_VA_LO..USER_VA_HI — the native user window.
#define ULO  0x400000000000UL
#define UHI  0x800000000000UL

#define EFAULT ((i64)-14)
#define EINVAL ((i64)-22)

static inline int wr_ok(u64 p, u64 n) {
    // n > 0 always at call sites; p+n cannot overflow past UHI.
    return p >= ULO && p + n <= UHI && p + n >= p;
}

// clock ids sharing the monotonic tick count: MONOTONIC(1),
// MONOTONIC_RAW(4), MONOTONIC_COARSE(6), BOOTTIME(7),
// BOOTTIME_ALARM(9). REALTIME(0)/REALTIME_COARSE(5)/
// REALTIME_ALARM(8) add the epoch base — same split as the syscall.
static inline void now_split(u64 clk, u64 *s, u64 *ns) {
    u64 t = VVAR_TICK;
    *s = t / 100;
    *ns = (t % 100) * 10000000UL;
    if (clk == 0 || clk == 5 || clk == 8) {
        *s += VVAR_EPOCH;
    }
}

long __vdso_clock_gettime(u64 clk, u64 ts) {
    // Unknown clockid EINVALs, mirroring sys_clock_gettime
    // (upstream clockid_to_kclock NULL -> -EINVAL; fixed ids
    // 0..=11). Caught by run-649 ltptest clock-monotonic: glibc
    // routes clock_gettime through this vDSO, so the syscall
    // fix alone was invisible to the test.
    if (clk > 11) {
        return EINVAL;
    }
    if (!wr_ok(ts, 16)) {
        return EFAULT;
    }
    u64 s, ns;
    now_split(clk, &s, &ns);
    volatile u64 *t = (volatile u64 *)ts;
    t[0] = s;
    t[1] = ns;
    return 0;
}

long __vdso_clock_getres(u64 clk, u64 res) {
    if (clk > 11) {
        return EINVAL; // unknown clockid, like clock_gettime
    }
    if (res == 0) {
        return 0;
    }
    if (!wr_ok(res, 16)) {
        return EFAULT;
    }
    volatile u64 *r = (volatile u64 *)res;
    r[0] = 0;
    r[1] = 10000000UL; // 10 ms — the apic tick quantum
    return 0;
}

long __vdso_gettimeofday(u64 tv, u64 tz) {
    (void)tz; // the syscall ignores tz too
    if (tv != 0) {
        if (!wr_ok(tv, 16)) {
            return EFAULT;
        }
        u64 s, ns;
        now_split(0, &s, &ns);
        volatile u64 *t = (volatile u64 *)tv;
        t[0] = s;
        t[1] = ns / 1000; // usec
    }
    return 0;
}

long __vdso_time(u64 tloc) {
    u64 s, ns;
    now_split(0, &s, &ns);
    (void)ns;
    if (tloc != 0) {
        if (!wr_ok(tloc, 8)) {
            return EFAULT;
        }
        *(volatile u64 *)tloc = s;
    }
    return (long)s;
}

long __vdso_getcpu(u64 cpu, u64 node, u64 tcache) {
    (void)tcache;
    if (cpu != 0) {
        if (!wr_ok(cpu, 4)) {
            return EFAULT;
        }
        *(volatile u32 *)cpu = 0;
    }
    if (node != 0) {
        if (!wr_ok(node, 4)) {
            return EFAULT;
        }
        *(volatile u32 *)node = 0;
    }
    return 0;
}
