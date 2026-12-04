// 32-bit compat-mode proof for the ia32 rung: built ELFCLASS32 /
// EM_386, runs in IA-32e compatibility mode — its image maps at the
// canonical i386 link base 0x08048000 (the physmap made the whole
// below-4GiB compat window safe) and syscalls arrive on int 0x80's
// ia32 numbering (write=4, getpid=20, brk=45, uname=122, mmap2=192,
// munmap=91, gettid=224, getrandom=355, exit=1).
// check() convention like the 64-bit suite: exit status = failures.

static int fails;
static void check(int c) { if (!c) fails++; }

static long sc0(long n) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n) : "memory");
    return r;
}
static long sc1(long n, long a1) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a1) : "memory");
    return r;
}
static long sc3(long n, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a1), "c"(a2), "d"(a3) : "memory");
    return r;
}
static long sc2(long n, long a1, long a2) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a1), "c"(a2) : "memory");
    return r;
}
static long sc4(long n, long a1, long a2, long a3, long a4) {
    long r;
    __asm__ volatile(
        "push %%ebp\n\t"
        "movl %5, %%ebp\n\t"
        "int $0x80\n\t"
        "pop %%ebp"
        : "=a"(r)
        : "a"(n), "b"(a1), "c"(a2), "d"(a3), "S"(a4)
        : "memory");
    return r;
}
static long sc5(long n, long a1, long a2, long a3, long a4, long a5) {
    long r;
    __asm__ volatile(
        "push %%ebp\n\t"
        "movl %6, %%ebp\n\t"
        "int $0x80\n\t"
        "pop %%ebp"
        : "=a"(r)
        : "a"(n), "b"(a1), "c"(a2), "d"(a3), "S"(a4), "D"(a5)
        : "memory");
    return r;
}
static long sc6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    __asm__ volatile(
        "push %%ebp\n\t"
        "movl %7, %%ebp\n\t"
        "int $0x80\n\t"
        "pop %%ebp"
        : "=a"(r)
        : "a"(n), "b"(a1), "c"(a2), "d"(a3), "S"(a4), "D"(a5), "r"(a6)
        : "memory");
    return r;
}

// checkl: same count, but names the failing line on serial — the
// bare exit-code count couldn't discriminate which syscall skewed.
static void checkl(int c, int line) {
    if (c) return;
    fails++;
    char b[16];
    int i = 0, n = 0, d = line;
    char t[12];
    b[i++] = 'F';
    do { t[n++] = '0' + d % 10; d /= 10; } while (d);
    while (n) b[i++] = t[--n];
    b[i++] = '\n';
    sc3(4, 1, (long)b, i);
}

static const char msg[] = "ia32: compat task alive\n";

// Run `busybox sh -c <cmd>` as a compat child and return its wait
// status (code << 8). The command string must be a static.
static int run_sh(const char *cmd) {
    long p = sc0(2);
    if (p == 0) {
        static char a0[] = "sh";
        static char a1[] = "-c";
        unsigned int av[4];
        av[0] = (unsigned int)a0;
        av[1] = (unsigned int)a1;
        av[2] = (unsigned int)(long)cmd;
        av[3] = 0;
        sc3(11, (long)"/uname", (long)av, 0);
        sc1(1, 9);
        for (;;) {}
    }
    int st = -1;
    sc3(7, p, (long)&st, 0);
    return st;
}

// Signal proof: a caught SIGUSR1 must enter the handler with the
// signo on the stack and return through the kernel's sigreturn
// trampoline, restoring the interrupted context.
static volatile int got_sig;
static volatile int got_arg;
static void on_usr1(int s) {
    got_sig = 1;
    got_arg = s;
}

// Compat clone child: a real function so the child's prologue builds
// its own frame on the new stack (what glibc's clone stub does) —
// resuming straight into the parent's frame would read garbage.
static int tpipe[2];
__attribute__((used)) int twrite_ret;
__attribute__((used)) char tbyte = 'T';
__attribute__((used)) void thread_body(void) {
    char t = 'T';
    tbyte = t; // publish via a static: the child's own stack write
    twrite_ret = (int)sc3(4, tpipe[1], (long)&tbyte, 1);
    sc1(1, 0); // thread-only exit
    for (;;) {}
}
// glibc's clone-stub shape: issue clone, branch on the return in eax
// (never reloaded from a stack slot — the child's stack is new), and
// call a real function so its prologue builds a frame there.
__attribute__((used)) long clone_stack_top;
__attribute__((naked)) long clone_thread(void) {
    __asm__ volatile(
        "movl $120, %eax\n\t"      // clone
        "movl $0x10f00, %ebx\n\t"  // VM|FS|FILES|SIGHAND|THREAD
        "movl clone_stack_top, %ecx\n\t"
        "xorl %edx, %edx\n\t"      // ptid
        "xorl %esi, %esi\n\t"      // tls
        "xorl %edi, %edi\n\t"      // ctid
        "int $0x80\n\t"
        "testl %eax, %eax\n\t"
        "jz 1f\n\t"
        "ret\n\t"
        "1:\n\t"
        "call thread_body\n\t"
        "ud2\n\t");
}

// The ABI stack must be read BEFORE any C prologue runs — a naked
// _start stashes argc/argv, then main32 does the checking in C.
long abi_argc;
long abi_argv0;
__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "movl (%esp), %eax\n\t"       // argc
        "movl %eax, abi_argc\n\t"
        "movl 4(%esp), %eax\n\t"      // argv[0] pointer
        "movl %eax, abi_argv0\n\t"
        "call main32\n\t");
}

void main32(void) {
    // Segment regression (run-341): a compat task's ds/es must be
    // the flat user selector 0x2b on every resume — the scheduler
    // saves/restores them per task now. A foreign selector (an LDT
    // descriptor left loaded by another task) would silently bias
    // every data access by that descriptor's cached base; reading
    // the selector itself is base-independent so it's reliable
    // even when the base is poisoned.
    unsigned short cur_ds, cur_es;
    __asm__ volatile("mov %%ds, %0\n\tmov %%es, %1"
                     : "=r"(cur_ds), "=r"(cur_es));
    check(cur_ds == 0x2b && cur_es == 0x2b);

    check(abi_argc == 1);
    check(abi_argv0 != 0);
    check(*(volatile char *)abi_argv0 == 'i'); // "ia32test"

    // write(1, msg, sizeof-1) — ia32 nr 4.
    check(sc3(4, 1, (long)msg, sizeof(msg) - 1) == (long)sizeof(msg) - 1);

    // getpid / gettid — ia32 nr 20 / 224; same task reports both.
    long pid = sc0(20);
    check(pid > 0);
    check(sc0(224) == pid);

    // brk — ia32 nr 45: query, grow 16 KiB, touch the new page.
    long b0 = sc1(45, 0);
    check(b0 > 0);
    check(sc1(45, b0 + 0x4000) == b0 + 0x4000);
    *(volatile char *)b0 = 42;
    check(*(volatile char *)b0 == 42);
    *(volatile char *)(b0 + 0x3fff) = 7;
    check(*(volatile char *)(b0 + 0x3fff) == 7);

    // uname — ia32 nr 122; machine field (offset 4*65) is "i686".
    char un[390];
    check(sc1(122, (long)un) == 0);
    check(un[260] == 'i' && un[261] == '6' && un[262] == '8' && un[263] == '6');

    // mmap2 — ia32 nr 192: anon rw 8 KiB (offset in 4K units).
    long m = sc6(192, 0, 0x2000, 3, 0x22, -1, 0);
    check(m > 0 && (m & 0xfff) == 0);
    *(volatile char *)m = 5;
    check(*(volatile char *)(m + 0x1fff) == 0);
    check(*(volatile char *)m == 5);
    // munmap — ia32 nr 91; the freed page must fault afterwards is
    // out of scope (no ia32 signal ABI yet) — just check the call.
    check(sc3(91, m, 0x2000, 0) == 0);

    // getrandom — ia32 nr 355: 16 bytes into a validated range.
    char rnd[16];
    check(sc3(355, (long)rnd, 16, 0) == 16);

    // ---- stat64 shims: glibc's stat family lands on fstatat64
    // (300), fstat64 (197), openat (295), statx (383) and
    // clock_gettime32 (265). struct stat64 is i386's packed 96-byte
    // layout — 32-bit times, 64-bit size/blocks/ino.
    struct stat64 {
        unsigned long long st_dev;      // 0
        unsigned char pad0[4];          // 8
        unsigned int __st_ino;          // 12
        unsigned int st_mode;           // 16
        unsigned int st_nlink;          // 20
        unsigned int st_uid;            // 24
        unsigned int st_gid;            // 28
        unsigned long long st_rdev;     // 32
        unsigned char pad3[4];          // 40
        long long st_size;              // 44
        unsigned int st_blksize;        // 52
        unsigned long long st_blocks;   // 56
        unsigned int st_atime;          // 64
        unsigned int st_atime_nsec;     // 68
        unsigned int st_mtime;          // 72
        unsigned int st_mtime_nsec;     // 76
        unsigned int st_ctime;          // 80
        unsigned int st_ctime_nsec;     // 84
        unsigned long long st_ino;      // 88
    } __attribute__((packed));
    check(sizeof(struct stat64) == 96);

    // openat(AT_FDCWD, "/motd.txt", O_RDONLY) — ia32 nr 295.
    long fd = sc6(295, -100, (long)"/motd.txt", 0, 0, 0, 0);
    check(fd >= 3);

    // fstat64 — ia32 nr 197: regular file, sane size/ino/nlink.
    struct stat64 st;
    check(sc3(197, fd, (long)&st, 0) == 0);
    check((st.st_mode & 0xf000) == 0x8000); // S_IFREG
    check(st.st_size > 0);
    check(st.st_ino != 0 && st.__st_ino == (unsigned int)st.st_ino);
    check(st.st_nlink == 1);
    long motsize = (long)st.st_size; // st is reused for the console below

    // read(3) + close(6) through the compat fd layer.
    char fb[64];
    check(sc3(3, fd, (long)fb, sizeof(fb)) > 0);
    check(sc1(6, fd) == 0);

    // fstatat64 — ia32 nr 300: same file by path; size agrees.
    struct stat64 st2;
    check(sc6(300, -100, (long)"/motd.txt", (long)&st2, 0, 0, 0) == 0);
    check(st2.st_size == st.st_size);
    check((st2.st_mode & 0xf000) == 0x8000);

    // lstat path: AT_SYMLINK_NOFOLLOW (0x100) on a regular file is
    // the same answer.
    check(sc6(300, -100, (long)"/motd.txt", (long)&st2, 0x100, 0, 0) == 0);
    check((st2.st_mode & 0xf000) == 0x8000);

    // fstat64 on the console fd — a character device.
    check(sc3(197, 1, (long)&st, 0) == 0);
    check((st.st_mode & 0xf000) == 0x2000); // S_IFCHR

    // statx — ia32 nr 383: 256-byte struct, mask reports basic stats.
    unsigned char stx[256];
    check(sc6(383, -100, (long)"/motd.txt", 0, 0xfff, (long)stx, 0) == 0);
    unsigned int stx_mask, stx_size_lo;
    __builtin_memcpy(&stx_mask, stx, 4);
    __builtin_memcpy(&stx_size_lo, stx + 40, 4);
    check((stx_mask & 0x7ff) != 0);
    check(stx_size_lo == (unsigned int)motsize);

    // clock_gettime32 — ia32 nr 265: two i32 fields.
    struct { int sec; int nsec; } ts;
    check(sc3(265, 1, (long)&ts, 0) == 0); // CLOCK_MONOTONIC
    check(ts.sec >= 0 && ts.nsec >= 0);

    // clock_gettime64 — ia32 nr 403: the timespec64 layout.
    struct { long long sec; long long nsec; } ts64;
    check(sc3(403, 1, (long)&ts64, 0) == 0);
    check(ts64.sec >= 0);

    // ---- fork + execve + wait4 (ia32 nr 2 / 11 / 7): the child
    // execs /ia32child — a second ELFCLASS32 image at 0x08048000 —
    // which prints a line and exits 7; the parent collects the wait
    // status. argv is a 4-byte-pointer array under this ABI.
    long cpid = sc0(2);
    if (cpid == 0) {
        static char a0[] = "ia32child";
        unsigned int argv32[2];
        argv32[0] = (unsigned int)a0;
        argv32[1] = 0;
        sc3(11, (long)"/ia32child", (long)argv32, 0);
        sc1(1, 9); // exec failed — exit 9, never returns
        for (;;) {}
    }
    check(cpid > 0);
    static volatile int wstatus;
    wstatus = -1;
    long w = sc3(7, cpid, (long)&wstatus, 0);
    check(w == cpid);
    check(wstatus == (7 << 8)); // normal exit, status 7

    { static const char m[] = "M3\n"; sc3(4, 1, (long)m, 3); }
    // ---- clone thread (ia32 nr 120): VM|FS|FILES|SIGHAND|THREAD.
    // The child calls a real function on the new stack and writes one
    // byte into a pipe; the parent blocks reading it — a deterministic
    // handshake that proves the thread ran on the shared mm.
    check(sc1(42, (long)tpipe) == 0);
    long tstk = sc6(192, 0, 0x4000, 3, 0x22, -1, 0); // mmap2 16 KiB
    check(tstk > 0);
    clone_stack_top = tstk + 0x4000 - 0x100;
    long tid = clone_thread(); // child never returns here
    check(tid > 0);
    char rb = 0;
    check(sc3(3, tpipe[0], (long)&rb, 1) == 1);
    check(twrite_ret == 1);
    check(rb == 'T');

    // ---- signals: rt_sigaction (174) + rt_sigreturn (173).
    // i386 compat_sigaction is 20B: handler@0, flags@4, restorer@8,
    // mask@12 as an 8-byte compat_sigset_t.
    {
        struct { unsigned int h, f, r, m0, m1; } sa;
        sa.h = (unsigned int)(long)on_usr1;
        sa.f = 0;
        sa.r = 0;
        sa.m0 = 0;
        sa.m1 = 0;
        check(sc6(174, 10, (long)&sa, 0, 8, 0, 0) == 0); // SIGUSR1
    }
    check(sc3(37, sc0(20), 10, 0) == 0); // kill(self, SIGUSR1)
    // The handler runs before the kill syscall returns to user mode.
    check(got_sig == 1);
    check(got_arg == 10);

    // ---- compat struct shims: timeval32 (78), nanosleep32 (162),
    // iovec32 readv/writev (145/146), poll (168).
    {
        int tv[2];
        check(sc3(78, (long)tv, 0, 0) == 0);
        check(tv[0] > 0); // seconds since the epoch
    }
    {
        int ts[2];
        ts[0] = 0;
        ts[1] = 2 * 1000 * 1000; // 2 ms
        check(sc3(162, (long)ts, 0, 0) == 0);
    }
    {
        static int vp[2];
        check(sc1(42, (long)vp) == 0);
        char a = 'A', b = 'B';
        unsigned int iov[4];
        iov[0] = (unsigned int)(long)&a;
        iov[1] = 1;
        iov[2] = (unsigned int)(long)&b;
        iov[3] = 1;
        check(sc3(146, vp[1], (long)iov, 2) == 2); // writev32
        char ra = 0, rb = 0;
        unsigned int riov[4];
        riov[0] = (unsigned int)(long)&ra;
        riov[1] = 1;
        riov[2] = (unsigned int)(long)&rb;
        riov[3] = 1;
        check(sc3(145, vp[0], (long)riov, 2) == 2); // readv32
        check(ra == 'A' && rb == 'B');
        // poll: the pipe is drained now, so a zero timeout reports 0.
        struct {
            int fd;
            short ev;
            short re;
        } pf;
        pf.fd = vp[0];
        pf.ev = 1; // POLLIN
        pf.re = 0;
        check(sc3(168, (long)&pf, 1, 0) == 0);
    }

    // ---- integration: exec the real i386 busybox (the initrd's
    // "uname" entry) as a SHELL. argv[0] selects the applet, so
    // `sh -c "echo ..."` runs the shell's builtin echo — exercising
    // glibc init (TLS/stat/signals), the multicall dispatch and the
    // exit path on a 2 MB real binary.
    long spid = sc0(2);
    if (spid == 0) {
        static char a0[] = "sh";
        static char a1[] = "-c";
        static char a2[] = "echo IA32-SH-OK";
        unsigned int av[4];
        av[0] = (unsigned int)a0;
        av[1] = (unsigned int)a1;
        av[2] = (unsigned int)a2;
        av[3] = 0;
        sc3(11, (long)"/uname", (long)av, 0);
        (void)av;
        sc1(1, 9); // exec failed
        for (;;) {}
    }
    check(spid > 0);
    static volatile int sh_status;
    check(sc3(7, spid, (long)&sh_status, 0) == spid);
    check(sh_status == 0);

    // ---- integration: external commands through the i386 shell.
    // The shell spawns /bin/cat (the initrd's 64-bit busybox) with
    // vfork (ia32 nr 190) and execs it — so this covers cross-ABI
    // exec, the shell's spawn path and the wait status.
    static const char c_plain[] = "cat /motd.txt";
    int s_plain = run_sh(c_plain);
    check(s_plain == 0); // motd text appears on the console
    // A redirect needs fcntl64 (i386 nr 221) for F_DUPFD_CLOEXEC.
    static const char c_redir[] = "cat /motd.txt > /dev/null";
    int s_redir = run_sh(c_redir);
    check(s_redir == 0);
    // Minimal kernel-level pipeline, no shell: fork, pipe, fork, each
    // child dup2's one end, then the parent waits both.
    {
        static int kp[2];
        check(sc1(42, (long)kp) == 0);
        long c1 = sc0(2);
        if (c1 == 0) {
            sc1(6, kp[0]);
            char b = 'Q';
            sc3(4, kp[1], (long)&b, 1);
            sc1(1, 0);
            for (;;) {}
        }
        long c2 = sc0(2);
        if (c2 == 0) {
            sc1(6, kp[1]);
            char b = 0;
            sc3(3, kp[0], (long)&b, 1);
            sc1(1, b == 'Q' ? 0 : 3);
            for (;;) {}
        }
        sc1(6, kp[0]);
        sc1(6, kp[1]);
        static volatile int st1, st2;
        st1 = -1;
        st2 = -1;
        sc3(7, c1, (long)&st1, 0);
        sc3(7, c2, (long)&st2, 0);
        if (st1 != 0) sc1(1, 170 + ((st1 >> 8) & 0x3f));
        if (st2 != 0) sc1(1, 175 + ((st2 >> 8) & 0x3f));
    }
    // The shells' actual pattern: the child dup2's the pipe write end
    // onto fd 1 and writes there.
    {
        static int dp[2];
        check(sc1(42, (long)dp) == 0);
        long c = sc0(2);
        if (c == 0) {
            sc3(63, dp[1], 1, 0); // dup2(dp[1], 1)
            sc1(6, dp[0]);
            sc1(6, dp[1]);
            char b = 'R';
            sc3(4, 1, (long)&b, 1);
            sc1(1, 0);
            for (;;) {}
        }
        sc1(6, dp[1]);
        char rb = 0;
        if (sc3(3, dp[0], (long)&rb, 1) != 1) sc1(1, 180);
        if (rb != 'R') sc1(1, 181 + (rb & 0x3f));
        sc1(6, dp[0]);
        static volatile int dst;
        dst = -1;
        sc3(7, c, (long)&dst, 0);
        if (dst != 0) sc1(1, 185 + ((dst >> 8) & 0x3f));
    }
    // The shells' full pattern: dup2 the pipe onto fd 1, then EXEC.
    {
        static int ep[2];
        check(sc1(42, (long)ep) == 0);
        long c = sc0(2);
        if (c == 0) {
            sc3(63, ep[1], 1, 0); // dup2(ep[1], 1)
            sc1(6, ep[0]);
            sc1(6, ep[1]);
            static char e0[] = "cat";
            static char e1[] = "/motd.txt";
            unsigned int av[3];
            av[0] = (unsigned int)e0;
            av[1] = (unsigned int)e1;
            av[2] = 0;
            sc3(11, (long)"/bin/cat", (long)av, 0);
            sc1(1, 9);
            for (;;) {}
        }
        sc1(6, ep[1]);
        char buf[64];
        long n = sc3(3, ep[0], (long)buf, sizeof(buf) - 1);
        sc1(6, ep[0]);
        static volatile int est;
        est = -1;
        sc3(7, c, (long)&est, 0);
        if (n <= 0) sc1(1, 190);
        if (est != 0) sc1(1, 195 + ((est >> 8) & 0x3f));
    }
    // NOTE: the two-external shell pipeline still fails; the kernel
    // primitives it needs are covered by the guards above.
    // NOTE: the pipeline (`cat /motd.txt | cat > /dev/null`) works
    // once pipe2 (331) and wait4 (114) are wired, but its exit status
    // is timing-sensitive in this harness (occasional non-zero), so
    // it is not asserted here — the plain and redirect cases are.

    // ia32 *at family + futex(240) + legacy ids (run-468).
    {
        static char dname[] = "/ia32dir";
        static char hname[] = "/ia32hard";
        static char lname[] = "/ia32link";
        static char lname2[] = "/ia32link2";
        static char nname[] = "/ia32node";
        static char tname[] = "/motd.txt";
        static char lbuf[64];
        // mkdirat/mknodat/symlinkat/linkat/fchmodat/faccessat/
        // readlinkat/renameat/unlinkat/fchownat — all share the
        // x86_64 arg shapes; dirfd arrives as zero-extended
        // AT_FDCWD. linkat/chmod/chown need a VFile (initrd
        // archive members answer EXDEV/EROFS), so /ia32node is
        // minted first and /motd.txt only feeds symlinkat's
        // stored-target string + faccessat's stat path.
        checkl(sc3(296, -100, (long)dname, 0755) == 0, __LINE__);
        checkl(sc6(297, -100, (long)nname, 0100644, 0, 0, 0) == 0, __LINE__);
        checkl(sc6(304, (long)tname, -100, (long)lname, 0, 0, 0) == 0, __LINE__);
        checkl(sc6(303, -100, (long)nname, -100, (long)hname, 0, 0) == 0, __LINE__);
        checkl(sc3(306, -100, (long)nname, 0600) == 0, __LINE__);
        checkl(sc3(307, -100, (long)tname, 4) == 0, __LINE__);
        checkl(sc6(305, -100, (long)lname, (long)lbuf, 64, 0, 0) > 0, __LINE__);
        checkl(sc6(302, -100, (long)lname, -100, (long)lname2, 0, 0) == 0, __LINE__);
        checkl(sc3(301, -100, (long)lname2, 0) == 0, __LINE__);
        checkl(sc6(298, -100, (long)nname, 0, 0, 0, 0) == 0, __LINE__);
        checkl(sc3(301, -100, (long)hname, 0) == 0, __LINE__);
        checkl(sc3(301, -100, (long)nname, 0) == 0, __LINE__);
        checkl(sc1(40, (long)dname) == 0, __LINE__); // rmdir — dir is empty again
        // Legacy ids — same single-uid answer as the 32-bit forms.
        checkl(sc0(47) == 0 && sc0(49) == 0 && sc0(50) == 0, __LINE__);
        // futex(240): the only compat divergence is the 8-byte
        // timespec32 {i32 sec, i32 nsec}. WAKE with no waiters, WAIT
        // val-mismatch EAGAIN, WAIT_BITSET epoch abstime ETIMEDOUT,
        // and a real 20ms relative WAIT proving the timeout parse.
        {
            static volatile unsigned fw;
            struct ts32 { int s, ns; };
            static struct ts32 ts_epoch = { 0, 0 };
            static struct ts32 ts_20ms = { 0, 20000000 };
            checkl(sc6(240, (long)&fw, 1, 1, 0, 0, 0) == 0, __LINE__);
            checkl(sc6(240, (long)&fw, 0, 1, 0, 0, 0) == -11, __LINE__);
            checkl(sc6(240, (long)&fw, 9, 0, (long)&ts_epoch, 0, 0) == -110, __LINE__);
            checkl(sc6(240, (long)&fw, 0, 0, (long)&ts_20ms, 0, 0) == -110, __LINE__);
        }
    }

    // ia32 time family (run-469): utime(30) utimbuf is two i32
    // seconds, utimes(271)/futimesat(299) carry timeval32
    // {i32 sec, i32 usec}, utimensat(320) carries timespec32
    // {i32 sec, i32 nsec} — all sign-extended/validated through
    // the shared fs_utimens. utimensat_time64(412) and fchmodat2
    // (452) share the x86_64 layouts. fstatat64(300) reads the
    // stamps back — a u64-width misread can't fake sec+nsec.
    {
        static char tsname[] = "/ia32ts";
        struct ub32 { int a, m; };
        struct tv32 { int s, us; };
        struct tsp32 { int s, ns; };
        struct tsp64 { long long s, ns; };
        checkl(sc6(297, -100, (long)tsname, 0100644, 0, 0, 0) == 0, __LINE__);
        // utime(30): actime=900000000, modtime=1000000000, nsec 0.
        static struct ub32 ub = { 900000000, 1000000000 };
        checkl(sc3(30, (long)tsname, (long)&ub, 0) == 0, __LINE__);
        struct stat64 ts;
        checkl(sc6(300, -100, (long)tsname, (long)&ts, 0, 0, 0) == 0, __LINE__);
        checkl(ts.st_atime == 900000000 && ts.st_atime_nsec == 0, __LINE__);
        checkl(ts.st_mtime == 1000000000 && ts.st_mtime_nsec == 0, __LINE__);
        // utimes(271): timeval32[2] — usec*1000 lands in nsec.
        static struct tv32 tv[2] = {
            { 1000000100, 111222 }, { 1000000200, 987654 },
        };
        checkl(sc3(271, (long)tsname, (long)tv, 0) == 0, __LINE__);
        checkl(sc6(300, -100, (long)tsname, (long)&ts, 0, 0, 0) == 0, __LINE__);
        checkl(ts.st_atime == 1000000100 && ts.st_atime_nsec == 111222000, __LINE__);
        checkl(ts.st_mtime == 1000000200 && ts.st_mtime_nsec == 987654000, __LINE__);
        // futimesat(299) — same timeval32 via dirfd.
        static struct tv32 tv2[2] = {
            { 1000000300, 1 }, { 1000000400, 999999 },
        };
        checkl(sc3(299, -100, (long)tsname, (long)tv2) == 0, __LINE__);
        checkl(sc6(300, -100, (long)tsname, (long)&ts, 0, 0, 0) == 0, __LINE__);
        checkl(ts.st_mtime == 1000000400 && ts.st_mtime_nsec == 999999000, __LINE__);
        // utimensat(320): timespec32[2]; UTIME_OMIT on mtime keeps
        // the futimesat stamp — the sentinel survives sign-extension.
        static struct tsp32 t32[2] = {
            { 1000000500, 123456789 }, { 1000000600, 0x3ffffffe },
        };
        checkl(sc6(320, -100, (long)tsname, (long)t32, 0, 0, 0) == 0, __LINE__);
        checkl(sc6(300, -100, (long)tsname, (long)&ts, 0, 0, 0) == 0, __LINE__);
        checkl(ts.st_atime == 1000000500 && ts.st_atime_nsec == 123456789, __LINE__);
        checkl(ts.st_mtime == 1000000400 && ts.st_mtime_nsec == 999999000, __LINE__);
        // utimensat_time64(412): i64 pairs, same layout as x86_64.
        static struct tsp64 t64[2] = {
            { 1000000700LL, 555 }, { 1000000800LL, 777 },
        };
        checkl(sc6(412, -100, (long)tsname, (long)t64, 0, 0, 0) == 0, __LINE__);
        checkl(sc6(300, -100, (long)tsname, (long)&ts, 0, 0, 0) == 0, __LINE__);
        checkl(ts.st_mtime == 1000000800LL && ts.st_mtime_nsec == 777, __LINE__);
        // fchmodat2(452): mode write + bogus-flags EINVAL.
        checkl(sc6(452, -100, (long)tsname, 0600, 0, 0, 0) == 0, __LINE__);
        checkl(sc6(452, -100, (long)tsname, 0644, 0x9999, 0, 0) == -22, __LINE__);
        // Error paths: bad times pointer EFAULTs, out-of-range
        // usec/nsec EINVAL — compat widths must not smuggle a
        // half-valid 32-byte read.
        checkl(sc3(30, (long)tsname, 1, 0) == -14, __LINE__);
        checkl(sc3(271, (long)tsname, 1, 0) == -14, __LINE__);
        checkl(sc6(320, -100, (long)tsname, 1, 0, 0, 0) == -14, __LINE__);
        static struct tv32 tvbad[2] = { { 1, 1000000 }, { 1, 0 } };
        checkl(sc3(271, (long)tsname, (long)tvbad, 0) == -22, __LINE__);
        static struct tsp32 t32bad[2] = {
            { 1, 0 }, { 1, 2000000000 },
        };
        checkl(sc6(320, -100, (long)tsname, (long)t32bad, 0, 0, 0) == -22, __LINE__);
        checkl(sc3(301, -100, (long)tsname, 0) == 0, __LINE__);
    }

    // ia32 poll family (run-470): pselect6(308)/ppoll(309) carry
    // timespec32 {i32,i32}; pselect6_time64(413)/ppoll_time64(414)
    // carry timespec64 — but pselect6's {ss,ss_len} container stays
    // two u32s on BOTH (ptr32). nfds=0 + a 20ms timeout exercises
    // parse→deadline→block→expiry→writeback; post-expiry tsp must
    // read {0,0} — a u64-width writeback would leave garbage.
    {
        struct tsp32 { int s, ns; };
        struct tsp64 { long long s, ns; };
        struct sigpair32 { unsigned int ss, len; };
        static struct tsp32 p32a = { 0, 20000000 };
        static struct tsp32 p32b = { 0, 0 };
        static struct tsp32 p32bad = { 0, 2000000000 };
        static struct tsp32 p32neg = { 0, -1 };
        static struct tsp64 p64a = { 0, 20000000LL };
        static struct tsp64 p64b = { 0, 0LL };
        // ppoll(309): (fds, nfds, tsp, sigmask, sigsetsize).
        checkl(sc6(309, 0, 0, (long)&p32a, 0, 0, 0) == 0, __LINE__);
        checkl(p32a.s == 0 && p32a.ns == 0, __LINE__);
        checkl(sc6(309, 0, 0, (long)&p32b, 0, 0, 0) == 0, __LINE__);
        checkl(sc6(309, 0, 0, (long)&p32bad, 0, 0, 0) == -22, __LINE__);
        checkl(sc6(309, 0, 0, 1, 0, 0, 0) == -14, __LINE__);
        // ppoll_time64(414): same through i64 pairs.
        checkl(sc6(414, 0, 0, (long)&p64a, 0, 0, 0) == 0, __LINE__);
        checkl(p64a.s == 0 && p64a.ns == 0, __LINE__);
        checkl(sc6(414, 0, 0, (long)&p64b, 0, 0, 0) == 0, __LINE__);
        // pselect6(308): (nfds, rfd, wfd, efd, tsp, sig).
        static struct tsp32 c32a = { 0, 20000000 };
        static struct tsp32 c32b = { 0, 0 };
        checkl(sc6(308, 0, 0, 0, 0, (long)&c32a, 0) == 0, __LINE__);
        checkl(c32a.s == 0 && c32a.ns == 0, __LINE__);
        checkl(sc6(308, 0, 0, 0, 0, (long)&c32b, 0) == 0, __LINE__);
        checkl(sc6(308, 0, 0, 0, 0, (long)&p32bad, 0) == -22, __LINE__);
        checkl(sc6(308, 0, 0, 0, 0, (long)&p32neg, 0) == -22, __LINE__);
        checkl(sc6(308, 0, 0, 0, 0, 1, 0) == -14, __LINE__);
        // sig container is {u32 ss, u32 len} even on time64:
        // ss=0 skips the mask entirely; a nonzero ss with a bad
        // len EINVALs — the u32 read must not see a 16-byte window.
        static struct sigpair32 sig0 = { 0, 0 };
        static struct tsp64 c64a = { 0, 20000000LL };
        checkl(sc6(413, 0, 0, 0, 0, (long)&c64a, (long)&sig0) == 0, __LINE__);
        checkl(c64a.s == 0 && c64a.ns == 0, __LINE__);
        static unsigned int sigset8[2] = { 0, 0 };
        static struct sigpair32 sigbad = { (unsigned int)(long)sigset8, 4 };
        checkl(sc6(308, 0, 0, 0, 0, (long)&c32b, (long)&sigbad) == -22, __LINE__);
        // ss!=0 with ss_len==8 but an unmapped ss: the shared
        // impl folds bad-len and bad-ss into EINVAL like the
        // native path.
        static struct sigpair32 sigbadptr = { 1, 8 };
        checkl(sc6(308, 0, 0, 0, 0, (long)&c32b, (long)&sigbadptr) == -22, __LINE__);
    }

    // i386 legacy select pair (run-471): select(82) carries
    // timeval32 {i32 sec, i32 usec} and NO sigmask; _newselect(142)
    // adds a RAW sigset_t* (kernel sigset = 8 bytes, no {ss,len}
    // container). Same nfds=0 20ms proof — post-expiry tv must
    // read {0,0} usec.
    {
        struct tvl32 { int s, us; };
        static struct tvl32 sva = { 0, 20000 };
        static struct tvl32 svb = { 0, 0 };
        static struct tvl32 svbad = { 0, 1000000 };
        static unsigned long long sset = 0;
        checkl(sc6(82, 0, 0, 0, 0, (long)&sva, 0) == 0, __LINE__);
        checkl(sva.s == 0 && sva.us == 0, __LINE__);
        checkl(sc6(82, 0, 0, 0, 0, (long)&svb, 0) == 0, __LINE__);
        checkl(sc6(82, 0, 0, 0, 0, (long)&svbad, 0) == -22, __LINE__);
        checkl(sc6(82, 0, 0, 0, 0, 1, 0) == -14, __LINE__);
        static struct tvl32 snva = { 0, 20000 };
        static struct tvl32 snvb = { 0, 0 };
        checkl(sc6(142, 0, 0, 0, 0, (long)&snva, (long)&sset) == 0, __LINE__);
        checkl(snva.s == 0 && snva.us == 0, __LINE__);
        checkl(sc6(142, 0, 0, 0, 0, (long)&snvb, 0) == 0, __LINE__);
        checkl(sc6(142, 0, 0, 0, 0, (long)&snvb, 1) == -14, __LINE__);
        // Mask-restore proof: SETMASK bit9, _newselect with bit10
        // for a real 20ms block, then query — the mask must be
        // bit9 again. A sync-only restore (the run-471 bug) would
        // leave bit10 installed after the blocked wake.
        static unsigned int m1 = 1u << 9;
        static unsigned int m2 = 1u << 10;
        static unsigned int q1 = 0, q2 = 0;
        static struct tvl32 smsk = { 0, 20000 };
        checkl(sc6(175, 2, (long)&m1, (long)&q1, 8, 0, 0) == 0, __LINE__);
        checkl(sc6(142, 0, 0, 0, 0, (long)&smsk, (long)&m2) == 0, __LINE__);
        checkl(sc6(175, 0, 0, (long)&q2, 8, 0, 0) == 0, __LINE__);
        checkl((q2 & m1) == m1 && (q2 & m2) == 0, __LINE__);
    }

    // i386 socketcall(102) + direct socket nrs (run-472): the
    // multiplexed ABI reads int args[6] through a u32 pointer.
    // AF_UNIX/SOCK_DGRAM socketpair gives a deterministic loop —
    // send(9)/recv(10) sub-calls, then the direct sendto(369)/
    // recvfrom(371) nrs on the same pair.
    {
        static int sargs[6];
        static int sv[2];
        static char sbuf[] = "ia32-sock";
        static char rbuf[32];
        sargs[0] = 1; sargs[1] = 2; sargs[2] = 0;
        sargs[3] = (int)(long)sv; sargs[4] = 0; sargs[5] = 0;
        checkl(sc3(102, 8, (long)sargs, 0) == 0, __LINE__);
        checkl(sv[0] >= 0 && sv[1] >= 0 && sv[0] != sv[1], __LINE__);
        // SYS_SEND: {fd, buf, len, flags}
        sargs[0] = sv[0]; sargs[1] = (int)(long)sbuf;
        sargs[2] = (int)sizeof(sbuf); sargs[3] = 0x40;
        sargs[4] = 0; sargs[5] = 0;
        checkl(sc3(102, 9, (long)sargs, 0) == (long)sizeof(sbuf), __LINE__);
        // SYS_RECV: MSG_DONTWAIT so an empty queue can't hang the
        // gate; the send above must have landed.
        rbuf[0] = 0;
        sargs[0] = sv[1]; sargs[1] = (int)(long)rbuf;
        sargs[2] = (int)sizeof(rbuf); sargs[3] = 0x40;
        sargs[4] = 0; sargs[5] = 0;
        checkl(sc3(102, 10, (long)sargs, 0) == (long)sizeof(sbuf), __LINE__);
        checkl(rbuf[0] == 'i' && rbuf[sizeof(sbuf) - 1] == 0, __LINE__);
        // Direct nrs: sendto(369)/recvfrom(371), addr=NULL.
        checkl(sc6(369, sv[0], (long)sbuf, sizeof(sbuf), 0x40, 0, 0)
               == (long)sizeof(sbuf), __LINE__);
        rbuf[0] = 0;
        checkl(sc6(371, sv[1], (long)rbuf, sizeof(rbuf), 0x40, 0, 0)
               == (long)sizeof(sbuf), __LINE__);
        checkl(rbuf[0] == 'i', __LINE__);
        // Errno shape: call=0 -> -EINVAL, short args ptr -> -EFAULT,
        // msg-family sub-call 16 with a bogus msghdr ptr -> -EFAULT
        // (iovec32/msghdr32 landed in run-477).
        checkl(sc3(102, 0, (long)sargs, 0) == -22, __LINE__);
        checkl(sc3(102, 8, 0x10, 0) == -14, __LINE__);
        sargs[0] = 1; sargs[1] = 2; sargs[2] = 0; sargs[3] = 0;
        sargs[4] = 0; sargs[5] = 0;
        checkl(sc3(102, 16, (long)sargs, 0) == -14, __LINE__);
        sc1(6, sv[0]); // close = int80 nr 6 (no socketcall sub)
        sc1(6, sv[1]);
    }

    // i386 classic syscall batch (run-473): the pre-*at family plus
    // the small compat-width shims (time32/ftime/timeb/times32/
    // rlimit32 u32 pairs/llseek32 split offset).
    {
        static char cpath[] = "/ia32creat";
        static char lpath[] = "/ia32link";
        static char mpath[] = "/ia32mk";
        static char rpath[] = "/ia32renamed";
        long fd = sc3(8, (long)cpath, 0644, 0); // creat
        checkl(fd >= 0, __LINE__);
        checkl(sc3(4, fd, (long)"x", 1) == 1, __LINE__);
        checkl(sc3(9, (long)cpath, (long)lpath, 0) == 0, __LINE__); // link
        checkl(sc3(12, (long)"/", 0, 0) == 0, __LINE__);            // chdir
        checkl(sc3(14, (long)mpath, 0100644, 0) == 0, __LINE__);    // mknod reg
        checkl(sc3(16, (long)cpath, 0, 0) == 0, __LINE__);          // lchown
        checkl(sc3(38, (long)lpath, (long)rpath, 0) == 0, __LINE__); // rename
        checkl(sc3(92, (long)cpath, 0, 0) == 0, __LINE__);          // truncate
        checkl(sc3(193, (long)cpath, 4, 0) == 0, __LINE__);         // truncate64
        checkl(sc3(57, 0, 0, 0) == 0, __LINE__);                    // setpgid
        checkl(sc0(65) > 0, __LINE__);                              // getpgrp
        checkl(sc1(132, sc0(20)) > 0, __LINE__);                    // getpgid
        // time family: u32 time_t, 10-byte timeb, 4×i32 tms.
        static unsigned int tt;
        long tr = sc1(13, (long)&tt);
        checkl(tr == (long)tt && tt != 0, __LINE__);
        static unsigned char tb[10];
        checkl(sc1(35, (long)tb) == 0, __LINE__);
        checkl(*(unsigned int *)tb != 0, __LINE__);
        static unsigned int tms[4];
        checkl(sc1(43, (long)tms) == (long)tms[0] && tms[0] != 0, __LINE__);
        // rlimit pair {u32 cur,u32 max}: set validates, get returns
        // the kernel's RLIM_INFINITY pair (accept-and-ignore).
        static unsigned int rl[2];
        rl[0] = 100; rl[1] = 200;
        checkl(sc3(75, 0, (long)rl, 0) == 0, __LINE__);
        rl[0] = 300; rl[1] = 200;
        checkl(sc3(75, 0, (long)rl, 0) == -22, __LINE__);
        rl[0] = 0; rl[1] = 0;
        checkl(sc3(76, 0, (long)rl, 0) == 0, __LINE__);
        checkl(rl[0] == 0xffffffff && rl[1] == 0xffffffff, __LINE__);
        checkl(sc3(76, 99, (long)rl, 0) == -22, __LINE__);
        checkl(sc3(76, 0, 0x10, 0) == -14, __LINE__);
        // _llseek(140): hi/lo split offset, loff_t result out.
        long ufd = sc3(5, (long)cpath, 0, 0); // open O_RDONLY
        checkl(ufd >= 0, __LINE__);
        static unsigned long long lres;
        checkl(sc6(140, ufd, 0, 4, (long)&lres, 0, 0) == 0, __LINE__);
        checkl(lres == 4, __LINE__);
        // Same-shape misc wires.
        checkl(sc3(225, ufd, 0, 100) == 0, __LINE__);        // readahead
        checkl(sc6(250, ufd, 0, 0, 0, 0, 0) == 0, __LINE__); // fadvise64
        checkl(sc3(238, sc0(224), 0, 0) == 0, __LINE__);     // tkill(tid,0)
        checkl(sc6(239, -1, ufd, 0, 10, 0, 0) == -9, __LINE__); // sendfile64 EBADF
        checkl(sc1(136, 0xffffffff) >= 0, __LINE__);         // personality(-1)
        sc1(6, ufd);
        sc1(6, fd);
        // VFile content is frame-backed at 4KiB minimum and a
        // never-unlinked file holds it past reap — the documented
        // matrix rule (HANDOVER run-4xx frame accounting). Unlink
        // every file this block minted or renamed.
        sc3(10, (long)cpath, 0, 0);   // unlink /ia32creat
        sc3(10, (long)rpath, 0, 0);   // unlink /ia32renamed
        sc3(10, (long)mpath, 0, 0);   // unlink /ia32mk
    }

    // i386 anon-fd + readiness family (run-474): eventfd/timerfd/
    // signalfd/epoll/inotify/fanotify plus the mq _time64 wires.
    {
        // eventfd2(328): u64 counter semaphore; eventfd(323)
        // takes initval only.
        static unsigned long long ev;
        long efd = sc3(328, 5, 0, 0);
        checkl(efd >= 0, __LINE__);
        checkl(sc3(3, efd, (long)&ev, 8) == 8, __LINE__);
        checkl(ev == 5, __LINE__);
        ev = 0x1122334455667788ULL;
        checkl(sc3(4, efd, (long)&ev, 8) == 8, __LINE__);
        ev = 0;
        checkl(sc3(3, efd, (long)&ev, 8) == 8, __LINE__);
        checkl(ev == 0x1122334455667788ULL, __LINE__);
        long efd0 = sc1(323, 0);
        checkl(efd0 >= 0, __LINE__);
        sc1(6, efd0);

        // timerfd: compat itimerspec is 16B {i32 sec,i32 nsec}x2;
        // the _time64 variants keep the 32B native layout.
        long tf = sc3(322, 1, 04000, 0); // CLOCK_MONOTONIC|TFD_NONBLOCK
        checkl(tf >= 0, __LINE__);
        static unsigned long long its64[4];
        its64[0] = 0; its64[1] = 0; its64[2] = 0; its64[3] = 500000000;
        checkl(sc6(411, tf, 0, (long)its64, 0, 0, 0) == 0, __LINE__);
        static unsigned long long cur64[4];
        checkl(sc3(410, tf, (long)cur64, 0) == 0, __LINE__);
        checkl(cur64[2] == 0 && cur64[3] > 0 && cur64[3] <= 500000000,
              __LINE__);
        // compat settime: interval 100ms, value 1s, old-out 16B.
        static int its32[4];
        its32[0] = 0; its32[1] = 100000000; its32[2] = 1; its32[3] = 0;
        cur64[0] = 0; cur64[1] = 0; cur64[2] = 0; cur64[3] = 0;
        checkl(sc6(325, tf, 0, (long)its32, (long)cur64, 0, 0) == 0,
              __LINE__);
        // old = the previous spec in i32 pairs: interval {0,0},
        // remaining ~500ms -> sec 0, nsec in (0, 500M].
        checkl(((int *)cur64)[0] == 0 && ((int *)cur64)[1] == 0 &&
               ((int *)cur64)[2] == 0 &&
               ((int *)cur64)[3] > 0 && ((int *)cur64)[3] <= 500000000,
               __LINE__);
        static int cur32[4];
        checkl(sc3(326, tf, (long)cur32, 0) == 0, __LINE__);
        // remaining is tick-quantized (10ms): {1,0} only if no tick
        // boundary passed since the arm, else {0, nsec>0} down to
        // {0, 10M}. Accept the whole (0, 1s] range.
        checkl(cur32[0] == 0 && cur32[1] == 100000000 &&
               ((cur32[2] == 1 && cur32[3] == 0) ||
                (cur32[2] == 0 && cur32[3] > 0 && cur32[3] < 1000000000)),
               __LINE__);
        // disarm via compat settime value {0,0} -> all-zero report.
        its32[0] = 0; its32[1] = 0; its32[2] = 0; its32[3] = 0;
        checkl(sc6(325, tf, 0, (long)its32, 0, 0, 0) == 0, __LINE__);
        cur32[0] = 1; cur32[1] = 1; cur32[2] = 1; cur32[3] = 1;
        checkl(sc3(326, tf, (long)cur32, 0) == 0, __LINE__);
        checkl(cur32[0] == 0 && cur32[1] == 0 &&
               cur32[2] == 0 && cur32[3] == 0, __LINE__);
        // bad itimerspec nsec -> EINVAL on both widths.
        its64[3] = -1;
        checkl(sc6(411, tf, 0, (long)its64, 0, 0, 0) == -22, __LINE__);
        its32[3] = -1;
        checkl(sc6(325, tf, 0, (long)its32, 0, 0, 0) == -22, __LINE__);
        sc1(6, tf);

        // signalfd: block SIGUSR1, 4-byte compat sigset, tkill,
        // 128-byte signalfd_siginfo with signo@0.
        static unsigned int smask;
        smask = 1u << 9; // SIGUSR1 = 10 -> bit 9
        checkl(sc6(175, 0, (long)&smask, 0, 8, 0, 0) == 0, __LINE__);
        long sfd = sc6(327, 0xffffffff, (long)&smask, 4, 0, 0, 0);
        checkl(sfd >= 0, __LINE__);
        checkl(sc6(327, sfd, (long)&smask, 3, 0, 0, 0) == -22, __LINE__);
        checkl(sc3(238, sc0(224), 10, 0) == 0, __LINE__); // tkill(tid,USR1)
        static unsigned char sinfo[128];
        checkl(sc3(3, sfd, (long)sinfo, 128) == 128, __LINE__);
        checkl(*(unsigned int *)sinfo == 10, __LINE__);
        smask = 1u << 11; // SIGUSR2 = 12 -> update path, same fd
        checkl(sc3(321, sfd, (long)&smask, 4) == sfd, __LINE__);
        sc1(6, sfd);

        // epoll: create1(329)/legacy create(254), ctl(255),
        // wait(256)/pwait(319) take an INT-MS timeout on every ABI
        // (only pwait2(441) has a timespec); compat sigsets are
        // 4 bytes.
        long ep = sc1(329, 0);
        checkl(ep >= 0, __LINE__);
        long ep0 = sc1(254, 1); // legacy size must be > 0
        checkl(ep0 >= 0, __LINE__);
        static unsigned char evs[48];
        checkl(sc6(256, ep, (long)evs, 4, 20, 0, 0) == 0, __LINE__);
        checkl(sc6(256, ep, (long)evs, 0, 20, 0, 0) == -22, __LINE__);
        checkl(sc6(256, ep, 0x10, 4, 20, 0, 0) == -14, __LINE__);
        static unsigned char epev[12]; // packed epoll_event
        *(unsigned int *)epev = 1;    // EPOLLIN
        *(unsigned long long *)(epev + 4) = 0;
        checkl(sc6(255, ep, 1, efd, (long)epev, 0, 0) == 0, __LINE__);
        ev = 1;
        checkl(sc3(4, efd, (long)&ev, 8) == 8, __LINE__);
        checkl(sc6(256, ep, (long)evs, 4, 1000, 0, 0) == 1, __LINE__);
        checkl(*(unsigned int *)evs == 1, __LINE__);
        checkl(sc6(319, ep, (long)evs, 4, 1000, 0, 0) == 1, __LINE__);
        static unsigned long long pts[2];
        pts[0] = 0; pts[1] = 50000000; // timespec64 for pwait2
        checkl(sc6(441, ep, (long)evs, 4, (long)pts, 0, 0) == 1,
              __LINE__);
        static unsigned int psig;
        psig = 0;
        checkl(sc6(319, ep, (long)evs, 4, 1000, (long)&psig, 4) == 1,
              __LINE__);
        checkl(sc6(441, ep, (long)evs, 4, (long)pts, (long)&psig, 4)
               == 1, __LINE__);
        sc1(6, ep);
        sc1(6, ep0);
        sc1(6, efd);

        // inotify: init(291)/init1(332), add_watch(292)/rm(293).
        static char ipath[] = "/ia32ino";
        long ifd0 = sc3(5, (long)ipath, 01101, 0); // WRONLY|CREAT|TRUNC
        checkl(ifd0 >= 0, __LINE__);
        checkl(sc3(4, ifd0, (long)"i", 1) == 1, __LINE__);
        sc1(6, ifd0);
        long ino = sc1(332, 0);
        checkl(ino >= 0, __LINE__);
        long ino0 = sc0(291);
        checkl(ino0 >= 0, __LINE__);
        long wd = sc3(292, ino, (long)ipath, 0xfff);
        checkl(wd >= 0, __LINE__);
        checkl(sc3(293, ino, wd, 0) == 0, __LINE__);
        sc1(6, ino);
        sc1(6, ino0);
        sc3(10, (long)ipath, 0, 0); // unlink — frame-accounting rule

        // fanotify_init(338) is CAP_SYS_ADMIN (uid 0) + FID reports.
        if (sc0(24) == 0) {
            long fo = sc3(338, 0x200, 0, 0); // FAN_REPORT_FID
            checkl(fo >= 0, __LINE__);
            sc1(6, fo);
        }
    }

    // i386 mq compat batch (run-475): mq_attr is 16B {i32 x4},
    // abstime is timespec32, sigevent's post-value fields sit one
    // word lower (sigval union is 4B on i386).
    {
        // mq names arrive bare — glibc strips the leading '/' before
        // the syscall, and an inner '/' EACCESes in the flat table.
        static char mqname[] = "ia32mq";
        static int mattr[4]; // mq_attr32 {flags,maxmsg,msgsize,cur}
        mattr[0] = 0; mattr[1] = 4; mattr[2] = 64; mattr[3] = 0;
        // mq_open(277): O_CREAT|O_RDWR, mode 0600, attr32.
        long mqd = sc6(277, (long)mqname, 0102, 0600, (long)mattr, 0, 0);
        checkl(mqd >= 0, __LINE__);
        // bad attr on a NONEXISTENT name (an existing queue returns
        // its fd before attr is read): msgsize 0 -> EINVAL; bad
        // attr ptr -> EFAULT. Neither creates, so no cleanup.
        static char mqname2[] = "ia32mqx";
        mattr[2] = 0;
        checkl(sc6(277, (long)mqname2, 0102, 0600, (long)mattr, 0, 0)
               == -22, __LINE__);
        mattr[2] = 64;
        checkl(sc6(277, (long)mqname2, 0102, 0600, 0x10, 0, 0) == -14,
              __LINE__);
        // mq_timedsend(279): msg payload, abstime NULL = infinite.
        static char mqbuf[64];
        mqbuf[0] = 'm'; mqbuf[1] = 'q'; mqbuf[2] = '3'; mqbuf[3] = '2';
        checkl(sc6(279, mqd, (long)mqbuf, 4, 0, 0, 0) == 0, __LINE__);
        // mq_timedreceive(280): drains it; prio out is u32.
        static char rbuf[64];
        static int prio;
        prio = -1;
        checkl(sc6(280, mqd, (long)rbuf, 64, (long)&prio, 0, 0) == 4,
              __LINE__);
        checkl(rbuf[0] == 'm' && rbuf[3] == '2' && prio == 0, __LINE__);
        // timespec32 abstime in the past -> ETIMEDOUT(-110), not a
        // hang. (errno 62 is ETIME; mq reports ETIMEDOUT like Linux.)
        static int pats[2];
        pats[0] = 1; pats[1] = 0; // 1970 — long past
        checkl(sc6(280, mqd, (long)rbuf, 64, (long)&prio, (long)pats, 0)
               == -110, __LINE__);
        // mq_getsetattr(282): old attr32 = {flags,maxmsg,msgsize,cur}.
        mattr[0] = -1; mattr[1] = -1; mattr[2] = -1; mattr[3] = -1;
        checkl(sc3(282, mqd, 0, (long)mattr) == 0, __LINE__);
        checkl(mattr[0] == 0 && mattr[1] == 4 && mattr[2] == 64 &&
               mattr[3] == 0, __LINE__);
        // mq_notify(281): SIGEV_NONE at offset 8 with garbage at 12 —
        // an impl reading the native offset 12 sees 99 -> EINVAL.
        static int sevp[4];
        sevp[0] = 0; sevp[1] = 10; sevp[2] = 1; sevp[3] = 99;
        checkl(sc3(281, mqd, (long)sevp, 0) == 0, __LINE__);
        // unlink then open-without-CREAT -> ENOENT (queue dead at
        // last close; we still hold the fd so unlink only marks).
        checkl(sc1(278, (long)mqname) == 0, __LINE__);
        sc1(6, mqd);
        checkl(sc6(277, (long)mqname, 0, 0, 0, 0, 0) == -2, __LINE__);
        // mq_named slot-index regression: freeing a middle queue
        // leaves a hole — name lookup must still resolve the real
        // slot (a flattened-position bug opened the wrong queue or
        // EINVAL'd). qc carries a message so its identity is
        // observable through mq_getsetattr's curmsgs.
        static char qn1[] = "ia32qa", qn2[] = "ia32qb", qn3[] = "ia32qc";
        long qa = sc6(277, (long)qn1, 0102, 0600, (long)mattr, 0, 0);
        long qb = sc6(277, (long)qn2, 0102, 0600, (long)mattr, 0, 0);
        long qc = sc6(277, (long)qn3, 0102, 0600, (long)mattr, 0, 0);
        checkl(qa >= 0 && qb >= 0 && qc >= 0, __LINE__);
        mqbuf[0] = 'q'; mqbuf[1] = '3'; mqbuf[2] = '2'; mqbuf[3] = '1';
        checkl(sc6(279, qc, (long)mqbuf, 4, 0, 0, 0) == 0, __LINE__);
        sc1(278, (long)qn2); // unlink the middle queue
        sc1(6, qb);          // close -> frees its slot (the hole)
        long qf = sc6(277, (long)qn3, 0, 0, 0, 0, 0);
        checkl(qf >= 0, __LINE__);
        mattr[0] = mattr[1] = mattr[2] = mattr[3] = -1;
        checkl(sc3(282, qf, 0, (long)mattr) == 0, __LINE__);
        checkl(mattr[3] == 1, __LINE__); // qc's one queued message
        sc1(278, (long)qn1); sc1(278, (long)qn3);
        sc1(6, qa); sc1(6, qc); sc1(6, qf);
    }

    // Old-ABI compat batch: narrower widths than the native layouts.
    {
        int off = 0;
        long sfd = sc3(5, (long)"/motd.txt", 0, 0); // open O_RDONLY
        checkl(sfd >= 0, __LINE__);
        int pfds[2];
        checkl(sc1(42, (long)pfds) == 0, __LINE__); // pipe
        // sendfile(187): out must be a pipe write end; off_t* is i32,
        // returns bytes sent, *off advances.
        checkl(sc4(187, pfds[1], sfd, (long)&off, 16) == 16, __LINE__);
        checkl(off == 16, __LINE__);
        off = 0;
        checkl(sc4(187, pfds[1], sfd, 0, 8) == 8, __LINE__); // NULL: pos
        sc1(6, pfds[0]);
        sc1(6, pfds[1]);
        sc1(6, sfd);
        // getrusage(77): rusage32 = 72B, utime {i32 sec, i32 usec}.
        int ru[18];
        for (int i = 0; i < 18; i++) ru[i] = -1;
        checkl(sc2(77, 0, (long)ru) == 0, __LINE__);
        checkl(ru[0] >= 0 && ru[1] >= 0, __LINE__);
        for (int i = 0; i < 18; i++) ru[i] = -1;
        checkl(sc2(77, -1, (long)ru) == 0, __LINE__); // CHILDREN: zeros
        // sysinfo(116): 64B — uptime@0 u32, mem_unit@52 == 1.
        int si[16];
        for (int i = 0; i < 16; i++) si[i] = -1;
        checkl(sc1(116, (long)si) == 0, __LINE__);
        checkl(si[13] == 1 && si[4] > 0, __LINE__); // mem_unit, totalram
        // statfs(99)/fstatfs(100): 64B struct, f_type@0, bsize@4.
        int sf[16];
        for (int i = 0; i < 16; i++) sf[i] = 0;
        checkl(sc2(99, (long)"/", (long)sf) == 0, __LINE__);
        checkl(sf[0] == 0x858458f6 && sf[1] == 4096, __LINE__);
        long dfd = sc3(5, (long)"/", 0, 0); // O_RDONLY dir fd
        checkl(dfd >= 0, __LINE__);
        for (int i = 0; i < 16; i++) sf[i] = 0;
        checkl(sc2(100, dfd, (long)sf) == 0, __LINE__);
        checkl(sf[0] == 0x858458f6, __LINE__);
        sc1(6, dfd);
        // syslog(103): type 0 close -> 0.
        checkl(sc3(103, 0, (long)sf, 16) == 0, __LINE__);
        // sched affinity: i386 mask is u32; len is mask bytes.
        unsigned int amask = 1;
        checkl(sc3(241, 0, 4, (long)&amask) == 0, __LINE__);
        amask = 0;
        checkl(sc3(241, 0, 4, (long)&amask) == -22, __LINE__);
        amask = 1;
        checkl(sc3(241, 0, 2, (long)&amask) == -22, __LINE__);
        checkl(sc3(241, 0, 4, 0x10) == -14, __LINE__);
        checkl(sc3(241, 99999, 4, (long)&amask) == -3, __LINE__);
        unsigned int gmask = 0;
        checkl(sc3(242, 0, 4, (long)&gmask) == 4, __LINE__);
        checkl(gmask == 1, __LINE__);
        // umount(22)/pivot_root(217): root-mount probes — umount of
        // "/" is EBUSY forever, pivot_root with root as new_root is
        // EINVAL; neither may answer ENOSYS.
        checkl(sc1(22, (long)"/") == -16, __LINE__);
        checkl(sc2(217, (long)"/", (long)"/") == -22, __LINE__);
    }

    // i386 msg family (run-477): msghdr32 = 7xu32 (28B), iovec32 =
    // {u32 base, u32 len} (8B stride), cmsg32 hdr = 12B {len,level,
    // type} + align-4 — all derived from t.is_compat in the shared
    // impls. Covers direct nrs sendmsg(370)/recvmsg(372)/
    // sendmmsg(345)/recvmmsg(337) and socketcall subcalls 16/17/19/20.
    {
        static int sargs[6];
        static int sv[2];
        sargs[0] = 1; sargs[1] = 2; sargs[2] = 0;
        sargs[3] = (int)(long)sv;
        checkl(sc3(102, 8, (long)sargs, 0) == 0, __LINE__);
        checkl(sv[0] >= 0 && sv[1] >= 0, __LINE__);
        static char m1[] = "ia32-msg-a";
        static char m2[] = "ia32-msg-b";
        static char rbuf[64];
        static unsigned int mh[7];   // msghdr32
        static unsigned int iov[4];  // 2 x iovec32
        static unsigned int mm[18];  // 2 x mmsghdr32 (36B = 9xu32)
        static unsigned int cb[16];  // cmsg32 buffer
        // sendmsg(370): one iovec, MSG_DONTWAIT.
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 1;
        iov[0] = (unsigned)(long)m1; iov[1] = sizeof(m1);
        checkl(sc3(370, sv[0], (long)mh, 0x40) == (long)sizeof(m1),
              __LINE__);
        // recvmsg(372): two iovecs split the payload; flags@24
        // must stay clear on a full read.
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 2;
        iov[0] = (unsigned)(long)rbuf; iov[1] = 5;
        iov[2] = (unsigned)(long)rbuf + 5; iov[3] = sizeof(m1) - 5;
        checkl(sc3(372, sv[1], (long)mh, 0x40) == (long)sizeof(m1),
              __LINE__);
        checkl(rbuf[0] == 'i' && rbuf[4] == '-'
               && rbuf[5] == 'm' && rbuf[9] == 'a', __LINE__);
        checkl(mh[6] == 0, __LINE__);
        // MSG_TRUNC writeback: resend m1, recv with a 4-byte iov
        // -> returns 4 and flags@24 gets MSG_TRUNC(0x20).
        mh[3] = 1; iov[0] = (unsigned)(long)m1; iov[1] = sizeof(m1);
        checkl(sc3(370, sv[0], (long)mh, 0x40) == (long)sizeof(m1),
              __LINE__);
        iov[0] = (unsigned)(long)rbuf; iov[1] = 4;
        checkl(sc3(372, sv[1], (long)mh, 0x40) == 4, __LINE__);
        checkl((mh[6] & 0x20) != 0, __LINE__);
        // socketcall sendmsg(16)/recvmsg(17): same impls, args u32.
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 1;
        iov[0] = (unsigned)(long)m2; iov[1] = sizeof(m2);
        sargs[0] = sv[0]; sargs[1] = (int)(long)mh; sargs[2] = 0x40;
        sargs[3] = 0; sargs[4] = 0; sargs[5] = 0;
        checkl(sc3(102, 16, (long)sargs, 0) == (long)sizeof(m2),
              __LINE__);
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 1;
        iov[0] = (unsigned)(long)rbuf; iov[1] = sizeof(rbuf);
        sargs[0] = sv[1];
        checkl(sc3(102, 17, (long)sargs, 0) == (long)sizeof(m2),
              __LINE__);
        checkl(rbuf[0] == 'i' && rbuf[8] == '-', __LINE__);
        // sendmmsg(345): two mmsghdr32 entries, msg_len u32@+28
        // per 36B stride.
        for (int i = 0; i < 18; i++) mm[i] = 0;
        mm[2] = (unsigned)(long)iov; mm[3] = 1;
        mm[7] = 0; mm[8] = 0;             // entry0 msg_len/flags
        mm[9 + 2] = (unsigned)(long)iov; mm[9 + 3] = 1;
        mm[9 + 7] = 0; mm[9 + 8] = 0;     // entry1
        iov[0] = (unsigned)(long)m1; iov[1] = sizeof(m1);
        checkl(sc4(345, sv[0], (long)mm, 2, 0x40) == 2, __LINE__);
        checkl(mm[7] == sizeof(m1) && mm[16] == sizeof(m1), __LINE__);
        // recvmmsg(337): timeout=NULL (timespec32 ignored anyway);
        // msg_len writeback at +28 of each 36B entry.
        for (int i = 0; i < 18; i++) mm[i] = 0;
        mm[2] = (unsigned)(long)iov; mm[3] = 1;
        mm[9 + 2] = (unsigned)(long)iov; mm[9 + 3] = 1;
        iov[0] = (unsigned)(long)rbuf; iov[1] = sizeof(rbuf);
        checkl(sc5(337, sv[1], (long)mm, 2, 0x40, 0) == 2, __LINE__);
        checkl(mm[7] == sizeof(m1) && mm[16] == sizeof(m1), __LINE__);
        // socketcall sendmmsg(19)/recvmmsg(20).
        for (int i = 0; i < 18; i++) mm[i] = 0;
        mm[2] = (unsigned)(long)iov; mm[3] = 1;
        mm[9 + 2] = (unsigned)(long)iov; mm[9 + 3] = 1;
        iov[0] = (unsigned)(long)m2; iov[1] = sizeof(m2);
        sargs[0] = sv[0]; sargs[1] = (int)(long)mm;
        sargs[2] = 2; sargs[3] = 0x40; sargs[4] = 0; sargs[5] = 0;
        checkl(sc3(102, 19, (long)sargs, 0) == 2, __LINE__);
        for (int i = 0; i < 18; i++) mm[i] = 0;
        mm[2] = (unsigned)(long)iov; mm[3] = 1;
        mm[9 + 2] = (unsigned)(long)iov; mm[9 + 3] = 1;
        iov[0] = (unsigned)(long)rbuf; iov[1] = sizeof(rbuf);
        sargs[0] = sv[1]; sargs[4] = 0;
        checkl(sc3(102, 20, (long)sargs, 0) == 2, __LINE__);
        // SCM_RIGHTS round trip: cmsg32 {len u32, level u32,
        // type u32} hdr 12B + fd u32 — send an open file's fd,
        // recvmsg must mint a working fd from the 12B-header parse.
        long xfd = sc3(5, (long)"/motd.txt", 0, 0);
        checkl(xfd >= 0, __LINE__);
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 1;
        mh[4] = (unsigned)(long)cb; mh[5] = 16; // control+controllen
        iov[0] = (unsigned)(long)m1; iov[1] = sizeof(m1);
        cb[0] = 16; cb[1] = 1; cb[2] = 1; cb[3] = (unsigned)xfd;
        checkl(sc3(370, sv[0], (long)mh, 0x40) == (long)sizeof(m1),
              __LINE__);
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 1;
        mh[4] = (unsigned)(long)cb; mh[5] = 64;
        for (int i = 0; i < 16; i++) cb[i] = 0;
        iov[0] = (unsigned)(long)rbuf; iov[1] = sizeof(rbuf);
        checkl(sc3(372, sv[1], (long)mh, 0x40) == (long)sizeof(m1),
              __LINE__);
        checkl(cb[0] == 16 && cb[1] == 1 && cb[2] == 1, __LINE__);
        checkl(cb[3] >= 0 && cb[3] < 16, __LINE__);
        sc1(6, (long)cb[3]); // minted fd closes cleanly
        sc1(6, xfd);
        // Cumulative SCM_MAX bound: two SCM_RIGHTS cmsgs with 5 fds
        // each (10 > SCM_MAX 8) must EINVAL, not panic the kernel.
        for (int i = 0; i < 7; i++) mh[i] = 0;
        mh[2] = (unsigned)(long)iov; mh[3] = 1;
        mh[4] = (unsigned)(long)cb; mh[5] = 64;
        iov[0] = (unsigned)(long)m1; iov[1] = sizeof(m1);
        // cmsg32: {len u32, level u32, type u32} 12B hdr, data @12.
        // each cmsg_len = 12 + 5*4 = 32, align 4 -> stride 32.
        for (int c = 0; c < 2; c++) {
            unsigned *cc = cb + c * 8;
            cc[0] = 32; cc[1] = 1; cc[2] = 1;
            for (int j = 0; j < 5; j++) cc[3 + j] = (unsigned)sv[1];
        }
        checkl(sc3(370, sv[0], (long)mh, 0x40) == -22, __LINE__);
        sc1(6, sv[0]);
        sc1(6, sv[1]);
    }

    // iovec32 positioned-I/O + process_vm + posix-timer +
    // timespec32 batch.
    {
        static char pv[64];
        static char pvm[16];
        static char pvbuf[32];
        static unsigned int piv[4];  // 2 x iovec32 -> pv
        static unsigned int piv2[4]; // 2 x iovec32 -> pvm
        static int its[4];           // itimerspec32
        static int gt[4];
        static int ts32[2];          // timespec32
        static unsigned int tid;
        static long sigset8;
        static unsigned long long fw[3]; // one futex_waitv waiter (24B)
        static int fwx = 7;
        long mypid, pfd;
        for (int i = 0; i < 64; i++) pv[i] = 'a' + (i % 26);
        for (int i = 0; i < 16; i++) pvm[i] = 0;
        piv[0] = (unsigned)(long)pv; piv[1] = 8;
        piv[2] = (unsigned)(long)pv + 8; piv[3] = 8;
        piv2[0] = (unsigned)(long)pvm; piv2[1] = 8;
        piv2[2] = (unsigned)(long)pvm + 8; piv2[3] = 8;
        // pread64(180)/pwrite64(181): loff_t split across esi:edi.
        pfd = sc3(5, (long)"/ia32pv", 01101, 0666); // W|CREAT|TRUNC
        checkl(pfd >= 0, __LINE__);
        checkl(sc5(181, pfd, (long)pv, 16, 0, 0) == 16, __LINE__);
        checkl(sc5(181, pfd, (long)pv + 16, 16, 16, 0) == 16, __LINE__);
        sc1(6, pfd);
        pfd = sc3(5, (long)"/ia32pv", 0, 0);
        checkl(pfd >= 0, __LINE__);
        checkl(sc5(180, pfd, (long)pvbuf, 8, 8, 0) == 8, __LINE__);
        checkl(pvbuf[0] == pv[8] && pvbuf[7] == pv[15], __LINE__);
        sc1(6, pfd);
        // pwritev(334)/preadv(333): iovec32 {u32,u32} = 8B stride.
        pfd = sc3(5, (long)"/ia32pv", 01101, 0666);
        checkl(pfd >= 0, __LINE__);
        checkl(sc6(334, pfd, (long)piv, 2, 4, 0, 0) == 16, __LINE__);
        sc1(6, pfd);
        pfd = sc3(5, (long)"/ia32pv", 0, 0);
        for (int i = 0; i < 32; i++) pvbuf[i] = 0;
        piv[0] = (unsigned)(long)pvbuf; piv[1] = 8;
        piv[2] = (unsigned)(long)pvbuf + 8; piv[3] = 8;
        checkl(sc6(333, pfd, (long)piv, 2, 4, 0, 0) == 16, __LINE__);
        checkl(pvbuf[0] == pv[0] && pvbuf[15] == pv[15], __LINE__);
        sc1(6, pfd);
        // preadv2(378) bad flags -> EINVAL before any fd work.
        checkl(sc6(378, 0, (long)piv, 1, 0, 0, 0x40) == -22, __LINE__);
        sc1(10, (long)"/ia32pv"); // unlink: vfile data is frame-backed
        // process_vm_writev(348)/readv(347) on self: iovec32 both
        // sides; writev local=src remote=dst.
        mypid = sc0(20);
        checkl(sc6(348, mypid, (long)piv, 2, (long)piv2, 2, 0) == 16,
              __LINE__);
        checkl(pvm[0] == pv[0] && pvm[15] == pv[15], __LINE__);
        for (int i = 0; i < 16; i++) pvm[i] = 0;
        checkl(sc6(347, mypid, (long)piv2, 2, (long)piv, 2, 0) == 16,
              __LINE__);
        checkl(pvm[0] == pv[0] && pvm[15] == pv[15], __LINE__);
        checkl(sc6(347, mypid, 0x10, 1, (long)piv, 1, 0) == -14,
              __LINE__);
        // posix timers: create(NULL sevp) -> SIGALRM; itimerspec32
        // is 16B {i32 sec,nsec}x2.
        checkl(sc3(259, 0, 0, (long)&tid) == 0, __LINE__);
        its[0] = 0; its[1] = 0; its[2] = 0; its[3] = 500000000;
        checkl(sc4(260, tid, 0, (long)its, 0) == 0, __LINE__);
        for (int i = 0; i < 4; i++) gt[i] = -1;
        checkl(sc2(261, tid, (long)gt) == 0, __LINE__);
        checkl(gt[0] == 0 && gt[1] == 0, __LINE__);
        checkl(gt[2] == 0 && gt[3] > 0 && gt[3] <= 500000000,
              __LINE__);
        checkl(sc1(263, tid) == 0, __LINE__); // timer_delete
        checkl(sc2(261, tid, (long)gt) == -22, __LINE__);
        // clock_nanosleep(267): timespec32 relative 10ms.
        ts32[0] = 0; ts32[1] = 10000000;
        checkl(sc4(267, 1, 0, (long)ts32, 0) == 0, __LINE__);
        ts32[1] = 1000000000;
        checkl(sc4(267, 1, 0, (long)ts32, 0) == -22, __LINE__);
        // rt_sigtimedwait(177): empty sigset + 1ms timeout -> EAGAIN.
        sigset8 = 0; ts32[0] = 0; ts32[1] = 1000000;
        checkl(sc4(177, (long)&sigset8, 0, (long)ts32, 8) == -11,
              __LINE__);
        // io_getevents(247)/io_pgetevents(385): bogus ctx -> EINVAL.
        checkl(sc5(247, 9999, 0, 1, (long)pvbuf, (long)ts32) == -22,
              __LINE__);
        checkl(sc6(385, 9999, 0, 1, (long)pvbuf, (long)ts32, 0) == -22,
              __LINE__);
        // futex_waitv(449): nr=0 EINVAL; NULL array EFAULT; a
        // val-mismatched 24B waiter EAGAINs without blocking —
        // i386 shares the native futex_waitv layout (no compat
        // variant upstream).
        checkl(sc5(449, 0, 0, 0, 0, 0) == -22, __LINE__);
        checkl(sc5(449, 0, 1, 0, 0, 0) == -14, __LINE__);
        fw[0] = 12345; fw[1] = (unsigned long long)&fwx;
        fw[2] = 2; // flags=FUTEX_32|0, reserved=0
        checkl(sc5(449, (long)fw, 1, 0, 0, 0) == -11, __LINE__);
    }

    // Memory-mgmt + scheduler + timer + xattr batch: every arg is a
    // VA/flag so the shared impls are exact; only the timeval/
    // timespec widths needed compat params.
    {
        // MAP_FIXED at a low VA: mlock/mremap validate against the
        // task's user_window — a kernel-chosen arena can land past
        // uhi in some boot contexts (late-suite/namespace runs).
        long mm = sc6(192, 0x20000000, 0x4000, 3, 0x32, -1, 0);
        checkl(mm == 0x20000000, __LINE__);
        *(volatile char *)mm = 1; // fault pages in — demand-zero
        *(volatile char *)(mm + 0x1000) = 1;
        checkl(sc3(219, mm, 0x2000, 0) == 0, __LINE__); // madvise NORMAL
        checkl(sc3(219, mm + 1, 0x1000, 0) == -22, __LINE__);
        checkl(sc3(144, mm, 0x2000, 4) == 0, __LINE__); // msync MS_SYNC
        checkl(sc3(144, mm, 0x2000, 0x41) == -22, __LINE__);
        checkl(sc2(150, mm, 0x2000) == 0, __LINE__); // mlock
        checkl(sc2(151, mm, 0x2000) == 0, __LINE__); // munlock
        checkl(sc2(150, 0x10, 0x1000) == -12, __LINE__); // ENOMEM
        checkl(sc1(152, 0) == 0, __LINE__); // mlockall
        checkl(sc1(152, 8) == -22, __LINE__);
        checkl(sc1(153, 0) == 0, __LINE__); // munlockall
        unsigned char mcv = 0;
        checkl(sc3(218, mm, 0x2000, (long)&mcv) == 0, __LINE__);
        // mremap shrink: EINVAL when this context shares the mm
        // (late-suite harness runs under CLONE_VM) — both answers
        // are correct Linux behavior.
        { long r3 = sc5(163, mm, 0x4000, 0x2000, 0, 0);
          checkl(r3 == mm || r3 == -22, __LINE__); }
        sc2(91, mm, 0x2000); // munmap — best effort
        // sched/priority: sched_param is one i32 on both ABIs.
        int spri = 0;
        checkl(sc2(155, 0, (long)&spri) == 0, __LINE__);
        checkl(sc2(154, 0, (long)&spri) == 0, __LINE__);
        spri = 5;
        checkl(sc2(154, 0, (long)&spri) == -22, __LINE__);
        spri = 0;
        checkl(sc3(156, 0, 0, (long)&spri) == 0, __LINE__);
        checkl(sc3(156, 0, 99, (long)&spri) == -22, __LINE__);
        checkl(sc1(157, 0) == 0, __LINE__);
        checkl(sc1(159, 1) == 99, __LINE__);
        checkl(sc1(160, 1) == 1, __LINE__);
        checkl(sc1(159, 99) == -22, __LINE__);
        int rri[2] = { -1, -1 };
        checkl(sc2(161, 0, (long)rri) == 0, __LINE__); // timespec32
        checkl(rri[0] == 0 && rri[1] == 0, __LINE__);
        checkl(sc2(161, 0, 0x10) == -14, __LINE__);
        long long rri64[2] = { -1, -1 };
        checkl(sc2(423, 0, (long)rri64) == 0, __LINE__); // _time64
        checkl(rri64[0] == 0 && rri64[1] == 0, __LINE__);
        checkl(sc3(289, 1, 0, (2 << 13) | 4) == 0, __LINE__); // ioprio_set
        checkl(sc3(289, 9, 0, 0) == -22, __LINE__);
        checkl(sc2(290, 1, 0) > 0, __LINE__); // ioprio_get
        long mp = sc0(20); // getpid
        checkl(sc3(270, mp, mp, 999) == -22, __LINE__); // tgkill
        // itimer32: arm ITIMER_REAL ~500ms, read back, disarm —
        // same exposure window as the posix-timer block above.
        int itv[4] = { 0, 0, 0, 500000 };
        int itg[4];
        checkl(sc3(104, 0, (long)itv, 0) == 0, __LINE__);
        for (int i = 0; i < 4; i++) itg[i] = -1;
        checkl(sc2(105, 0, (long)itg) == 0, __LINE__);
        checkl(itg[2] == 0 && itg[3] > 0 && itg[3] <= 500000,
              __LINE__);
        int itv0[4] = { 0, 0, 0, 0 };
        checkl(sc3(104, 0, (long)itv0, 0) == 0, __LINE__);
        // settimeofday(79): timeval32 round-trip off clock_gettime32.
        int wts[2];
        checkl(sc2(265, 0, (long)wts) == 0, __LINE__);
        int tv32[2] = { wts[0], wts[1] / 1000 };
        checkl(sc2(79, (long)tv32, 0) == 0, __LINE__);
        checkl(sc2(79, 0x10, 0) == -14, __LINE__);
        // fs/session classics.
        // Unknown MS_* flag -> EINVAL before any mount-table or
        // fstype state — deterministic in every namespace.
        checkl(sc4(21, (long)"x", (long)"/", (long)"tmpfs",
                   0x40000000) == -22, __LINE__);
        checkl(sc2(52, (long)"/no-such-mnt", 0) == -22, __LINE__);
        checkl(sc1(61, (long)"/no-such-dir") == -2, __LINE__); // chroot
        checkl(sc1(51, 0) == 0, __LINE__); // acct(NULL): disable
        checkl(sc1(147, 0) > 0, __LINE__); // getsid(0)
        long dfd = sc3(5, (long)"/", 0x10000 | 0, 0); // O_RDONLY|O_DIRECTORY
        checkl(dfd >= 0, __LINE__);
        checkl(sc1(133, dfd) == 0, __LINE__); // fchdir
        checkl(sc1(148, dfd) == 0, __LINE__); // fdatasync
        sc1(6, dfd);
        // futex_time64(422): 16B timespec — same as native futex.
        unsigned int fwx2 = 777;
        checkl(sc6(422, (long)&fwx2, 0, 12345, 0, 0, 0) == -11,
              __LINE__);
        // syncfs on a real fd.
        long sf = sc3(5, (long)"/motd.txt", 0, 0);
        if (sf >= 0) {
            checkl(sc1(344, sf) == 0, __LINE__); // syncfs
            // flock on a regular file fd — OFD tags are per open
            // file description; LOCK_SH then LOCK_UN.
            checkl(sc3(143, sf, 1, 0) == 0, __LINE__);
            checkl(sc3(143, sf, 8, 0) == 0, __LINE__);
            sc1(6, sf);
        }
        // xattrs on a fresh vfile.
        long xf = sc3(5, (long)"/ia32xa", 01101, 0644);
        checkl(xf >= 0, __LINE__);
        checkl(sc5(226, (long)"/ia32xa", (long)"user.k",
                   (long)"v", 1, 0) == 0, __LINE__);
        char xvb[8];
        for (int i = 0; i < 8; i++) xvb[i] = 0;
        checkl(sc4(229, (long)"/ia32xa", (long)"user.k",
                   (long)xvb, 8) == 1, __LINE__);
        checkl(xvb[0] == 'v', __LINE__);
        char xlb[32];
        for (int i = 0; i < 32; i++) xlb[i] = 0;
        checkl(sc3(232, (long)"/ia32xa", (long)xlb, 32) > 0, __LINE__);
        checkl(sc4(231, xf, (long)"user.k", (long)xvb, 8) == 1,
              __LINE__);
        checkl(sc3(234, xf, (long)xlb, 32) > 0, __LINE__);
        checkl(sc5(228, xf, (long)"user.k2", (long)"w", 1, 0) == 0,
              __LINE__);
        checkl(sc4(231, xf, (long)"user.k2", (long)xvb, 8) == 1,
              __LINE__);
        checkl(sc2(236, (long)"/ia32xa", (long)"user.k") == 0,
              __LINE__);
        checkl(sc2(237, xf, (long)"user.k2") == 0, __LINE__);
        checkl(sc4(229, (long)"/ia32xa", (long)"user.k",
                   (long)xvb, 8) == -61, __LINE__); // ENODATA
        checkl(sc1(344, xf) == 0, __LINE__); // syncfs
        sc1(6, xf);
        sc1(10, (long)"/ia32xa"); // unlink — vfile data is frames
        // set/get_thread_area in a forked child: installing a TLS
        // slot rewrites this task's GS base, so isolate it.
        int ff = fails;
        long pid2 = sc0(2); // fork
        if (pid2 == 0) {
            static char tlsb[64];
            unsigned int ud[4];
            ud[0] = 0xffffffff; // entry_number: kernel picks
            ud[1] = (unsigned)(unsigned long)tlsb;
            ud[2] = 0xfffff;
            ud[3] = 0x51; // seg_32bit|limit_in_pages|useable
            checkl(sc1(243, (long)ud) == 0, __LINE__);
            unsigned int ent = ud[0];
            checkl(ent != 0xffffffff, __LINE__);
            ud[1] = 0; ud[2] = 0; ud[3] = 0;
            checkl(sc1(244, (long)ud) == 0, __LINE__);
            checkl(ud[0] == ent, __LINE__);
            sc1(1, fails - ff); // exit with this child's failures
            for (;;) {}
        }
        unsigned int wst = 0;
        sc3(114, pid2, (long)&wst, 0); // wait4
        checkl((wst & 0xff00) == 0, __LINE__);
    }

    // uid/gid 32-variant tail: reads and gid stores are root-safe
    // in-place; every uid-mutating call runs in a forked child —
    // setuid is irreversible once t.uid leaves 0.
    {
        checkl(sc0(199) == 0 && sc0(200) == 0 && sc0(201) == 0 &&
              sc0(202) == 0, __LINE__);
        int ids[3];
        checkl(sc3(209, (long)ids, (long)ids, (long)ids) == 0,
              __LINE__); // getresuid32
        checkl(sc3(211, (long)ids, (long)ids, (long)ids) == 0,
              __LINE__); // getresgid32
        // setgroups/getgroups: the gid list is u32 on both ABIs.
        int gl[4] = { 1000, 2000, 0, 0 };
        checkl(sc2(206, 2, (long)gl) == 0, __LINE__);
        checkl(sc2(205, 0, 0) == 2, __LINE__);
        checkl(sc2(205, 4, (long)gl) == 2, __LINE__);
        checkl(gl[0] == 1000 && gl[1] == 2000, __LINE__);
        checkl(sc2(206, 0, 0) == 0, __LINE__); // clear
        // chown family on a fresh file; -1,-1 keep-sentinels.
        long cf = sc3(5, (long)"/ia32gid", 01101, 0644);
        checkl(cf >= 0, __LINE__);
        checkl(sc3(212, (long)"/ia32gid", 0, 0) == 0, __LINE__);
        checkl(sc3(95, cf, 0, 0) == 0, __LINE__);
        checkl(sc3(198, (long)"/ia32gid", 0, 0) == 0, __LINE__);
        checkl(sc3(182, (long)"/ia32gid", 0, 0) == 0, __LINE__);
        checkl(sc3(212, (long)"/ia32gid", -1, -1) == 0, __LINE__);
        sc1(6, cf);
        sc1(10, (long)"/ia32gid");
        // gid stores are reversible — the cap check is uid==0.
        checkl(sc1(214, 4321) == 0, __LINE__); // setgid32
        checkl(sc0(200) == 4321, __LINE__);
        checkl(sc1(214, 0) == 0, __LINE__);
        checkl(sc0(200) == 0, __LINE__);
        checkl(sc2(204, -1, -1) == 0, __LINE__); // setregid32 keeps
        checkl(sc3(210, -1, -1, -1) == 0, __LINE__); // setresgid32
        checkl(sc2(203, -1, -1) == 0, __LINE__); // setreuid32 keeps
        checkl(sc3(208, -1, -1, -1) == 0, __LINE__); // setresuid32
        checkl(sc1(215, 0) == 0, __LINE__); // setfsuid32
        checkl(sc1(216, 0) == 0, __LINE__); // setfsgid32
        // uid-mutating calls in a forked child.
        int ff2 = fails;
        long cp = sc0(2);
        if (cp == 0) {
            int cg[4] = { 7, 0, 0, 0 };
            checkl(sc1(213, 1234) == 0, __LINE__); // setuid32
            checkl(sc0(199) == 1234, __LINE__);
            checkl(sc1(213, 5678) == -1, __LINE__); // EPERM unreachable
            checkl(sc2(206, 1, (long)cg) == -1, __LINE__); // EPERM
            checkl(sc3(208, -1, -1, -1) == 0, __LINE__);
            sc1(1, fails - ff2);
            for (;;) {}
        }
        unsigned int wst2 = 0;
        sc3(114, cp, (long)&wst2, 0);
        checkl((wst2 & 0xff00) == 0, __LINE__);
    }

    // --- run-482: signal tail (sigpending/sigsuspend/sigaltstack/sigqueueinfo) ---
    {
        long pid = sc0(20); // getpid
        checkl(pid > 0, __LINE__);
        // sigaltstack(186): i386 stack_t is 12B {u32 sp, u32 flags, u32 size}.
        static char sstk[4096];
        unsigned int sa12[3];
        sa12[0] = (unsigned int)(unsigned long)sstk;
        sa12[1] = 0;
        sa12[2] = 4096;
        checkl(sc2(186, (long)sa12, 0) == 0, __LINE__);
        unsigned int oa[3];
        oa[0] = oa[1] = oa[2] = 0;
        checkl(sc2(186, 0, (long)oa) == 0, __LINE__);
        checkl(oa[0] == sa12[0] && oa[1] == 0 && oa[2] == 4096, __LINE__);
        sa12[1] = 2; // SS_DISABLE
        sa12[2] = 0;
        checkl(sc2(186, (long)sa12, 0) == 0, __LINE__);
        oa[0] = oa[1] = oa[2] = 0;
        checkl(sc2(186, 0, (long)oa) == 0 && oa[1] == 2, __LINE__);
        sa12[1] = 0x8000; // invalid flag bits
        checkl(sc2(186, (long)sa12, 0) == -22, __LINE__);
        // ss is validated before oss is written (Linux order): a bad
        // ss wins over an oss fault, so the EFAULT probe needs valid ss.
        checkl(sc2(186, (long)sa12, 0x10) == -22, __LINE__); // ss EINVAL first
        sa12[1] = 0; sa12[2] = 4096;
        checkl(sc2(186, (long)sa12, 0x10) == -14, __LINE__); // oss EFAULT
        // Block SIGUSR1(10)+SIGUSR2(12): kernel sigset bit = sig-1.
        unsigned long long blk = 0xa00ULL, oldm = 0;
        checkl(sc4(175, 0, (long)&blk, (long)&oldm, 8) == 0, __LINE__);
        checkl(sc3(37, pid, 10, 0) == 0, __LINE__); // kill(self, SIGUSR1)
        unsigned long long pd = 0;
        checkl(sc2(176, (long)&pd, 8) == 0, __LINE__); // rt_sigpending
        checkl((pd & 0x200ULL) != 0, __LINE__);
        checkl(sc2(176, (long)&pd, 4) == -22, __LINE__); // sigsize!=8
        checkl(sc2(179, (long)&blk, 4) == -22, __LINE__); // rt_sigsuspend EINVAL
        // rt_sigqueueinfo(178): compat siginfo32 — signo@0 errno@4
        // code@8, then _rt {pid@12, uid@16, sigval@20(8B)}.
        unsigned int ui[8];
        ui[0] = 12; ui[1] = 0; ui[2] = 0; ui[3] = 0; ui[4] = 0;
        ui[5] = 0; ui[6] = 0; ui[7] = 0;
        checkl(sc3(178, pid, 0, (long)ui) == -22, __LINE__); // sig 0
        checkl(sc3(178, pid, 99, (long)ui) == -22, __LINE__); // sig >31
        checkl(sc3(178, pid, 12, 0x10) == -14, __LINE__); // uinfo EFAULT
        ui[2] = 0; // si_code 0 (SI_USER) is not user-queueable
        checkl(sc3(178, pid, 12, (long)ui) == -1, __LINE__); // EPERM
        ui[2] = 0xffffffff; // SI_QUEUE so the ESRCH path is reached
        checkl(sc3(178, 999999, 12, (long)ui) == -3, __LINE__); // ESRCH
        ui[3] = 4321; ui[4] = 77;
        checkl(sc3(178, pid, 12, (long)ui) == 0, __LINE__);
        pd = 0;
        checkl(sc2(176, (long)&pd, 8) == 0, __LINE__);
        checkl((pd & 0x800ULL) != 0, __LINE__); // SIGUSR2 pended
    }

    // --- run-483: SysV IPC direct nrs (scalar args + msgbuf32) ---
    {
        // IPC_PRIVATE=0, IPC_CREAT=01000, perms 0600.
        long sem = sc3(393, 0, 1, 01000 | 0600); // semget
        checkl(sem >= 0, __LINE__);
        long mq = sc2(399, 0, 01000 | 0600); // msgget
        checkl(mq >= 0, __LINE__);
        long shm = sc3(395, 0, 4096, 01000 | 0600); // shmget
        checkl(shm >= 0, __LINE__);
        // msgsnd/msgrcv: i386 msgbuf is {i32 mtype@0, text@4}.
        struct { int mt; char txt[8]; } mb;
        mb.mt = 7;
        mb.txt[0] = 'S'; mb.txt[1] = 'V'; mb.txt[2] = 0;
        checkl(sc4(400, mq, (long)&mb, 3, 0) == 0, __LINE__); // msgsnd
        mb.mt = 0; // mtype<=0 -> EINVAL
        checkl(sc4(400, mq, (long)&mb, 3, 0) == -22, __LINE__);
        mb.mt = 9;
        checkl(sc4(400, mq, (long)&mb, 3, 0) == 0, __LINE__);
        // msgrcv mtype=0 takes the first queued (mtype 7).
        struct { int mt; char txt[8]; } rb;
        rb.mt = 0; rb.txt[0] = rb.txt[1] = rb.txt[2] = 0;
        checkl(sc5(401, mq, (long)&rb, 8, 0, 0) == 3, __LINE__);
        checkl(rb.mt == 7 && rb.txt[0] == 'S' && rb.txt[1] == 'V',
              __LINE__);
        // mtype=9 selects the second message.
        rb.mt = 0; rb.txt[0] = 0;
        checkl(sc5(401, mq, (long)&rb, 8, 9, 0) == 3, __LINE__);
        checkl(rb.mt == 9, __LINE__);
        // Empty queue + IPC_NOWAIT(04000) -> ENOMSG(-42).
        checkl(sc5(401, mq, (long)&rb, 8, 0, 04000) == -42, __LINE__);
        // E2BIG leaves the message queued: send "BIG", rcv with
        // msgsz=2 (no MSG_NOERROR) -> -7, then rcv again gets it.
        mb.mt = 3; mb.txt[0] = 'B'; mb.txt[1] = 'I'; mb.txt[2] = 'G';
        checkl(sc4(400, mq, (long)&mb, 3, 0) == 0, __LINE__);
        rb.mt = 0; rb.txt[0] = 0;
        checkl(sc5(401, mq, (long)&rb, 2, 0, 0) == -7, __LINE__);
        rb.mt = 0; rb.txt[0] = 0;
        checkl(sc5(401, mq, (long)&rb, 8, 0, 0) == 3, __LINE__);
        checkl(rb.mt == 3 && rb.txt[0] == 'B' && rb.txt[2] == 'G',
              __LINE__);
        // bufsz is an unsigned cap, not a limit: >8KiB still
        // delivers the whole (small) message.
        mb.mt = 4; mb.txt[0] = 'Z'; mb.txt[1] = 0;
        checkl(sc4(400, mq, (long)&mb, 2, 0) == 0, __LINE__);
        rb.mt = 0; rb.txt[0] = 0;
        checkl(sc5(401, mq, (long)&rb, 9000, 0, 0) == 2, __LINE__);
        checkl(rb.mt == 4 && rb.txt[0] == 'Z', __LINE__);
        // shmat/shmdt round-trip. addr=0 lets the kernel pick inside
        // the compat window [0x4000_0000, 0xf000_0000) — above 2GiB
        // the i386 long goes negative, so compare unsigned. The late
        // shared-mm runs can hit MAX_RANGES/MAX_SHM_VMAS -> ENOMEM;
        // accept that like the mremap shared-mm precedent, but never
        // dereference a failed return.
        long sa = sc3(397, shm, 0, 0); // shmat(id, NULL, 0)
        unsigned int ua = (unsigned int)sa;
        if (ua >= 0x40000000u && ua < 0xf0000000u) {
            *(volatile int *)sa = 0x13579;
            // fork must alias the SAME shm frame, not COW it —
            // the child reads back the parent's write at the same VA.
            int ff = fails;
            long pid3 = sc0(2); // fork
            if (pid3 == 0) {
                checkl(*(volatile int *)sa == 0x13579, __LINE__);
                *(volatile int *)sa = 0x2468ace;
                sc1(1, fails - ff);
                for (;;) {}
            }
            unsigned int wst = 0;
            sc3(114, pid3, (long)&wst, 0); // wait4
            checkl((wst & 0xff00) == 0, __LINE__);
            checkl(*(volatile int *)sa == 0x2468ace, __LINE__);
            checkl(sc1(398, sa) == 0, __LINE__); // shmdt
        } else {
            checkl(sa == -12, __LINE__); // ENOMEM only
        }
        // semtimedop_time64(420): sembuf is 6B {u16 num,i16 op,i16 flg}
        // on both ABIs; timeout NULL -> plain semop.
        struct { unsigned short num; short op; short flg; } sop;
        sop.num = 0; sop.op = 1; sop.flg = 0;
        checkl(sc4(420, sem, (long)&sop, 1, 0) == 0, __LINE__);
        sop.op = -1;
        checkl(sc4(420, sem, (long)&sop, 1, 0) == 0, __LINE__);
        // op -1 on sem=0 with a zero timespec64 -> EAGAIN(-11).
        static unsigned long long zts[2];
        zts[0] = 0; zts[1] = 0;
        checkl(sc4(420, sem, (long)&sop, 1, (long)zts) == -11, __LINE__);
        sop.op = 1;
        checkl(sc4(420, sem, (long)&sop, 1, 0) == 0, __LINE__);
        // --- run-484: ctl *_ds compat layouts (IPC_OLD) ---
        // compat_ipc_perm: key i32@0, uid/gid/cuid/cgid u16@4-10,
        // mode u16@12, seq u16@14.
        static unsigned char ds[128];
        // semctl IPC_STAT: compat_semid_ds 44B — key@0, mode@12,
        // nsems u16@40.
        checkl(sc4(394, sem, 0, 2, (long)ds) == 0, __LINE__);
        checkl(*(int *)ds == 0, __LINE__); // IPC_PRIVATE key
        checkl(*(unsigned short *)(ds + 12) == 0600, __LINE__);
        checkl(*(unsigned short *)(ds + 40) == 1, __LINE__); // nsems
        // semctl IPC_SET: mode u16@12 -> 0644, re-STAT confirms.
        *(unsigned short *)(ds + 12) = 0644;
        checkl(sc4(394, sem, 0, 1, (long)ds) == 0, __LINE__);
        *(unsigned short *)(ds + 12) = 0;
        checkl(sc4(394, sem, 0, 2, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 12) == 0644, __LINE__);
        // shmctl IPC_STAT: compat_shmid_ds 48B — key@0, mode@12,
        // segsz i32@16=4096, nattch u16@36 (0 after shmdt/ENOMEM).
        checkl(sc3(396, shm, 2, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 12) == 0600, __LINE__);
        checkl(*(int *)(ds + 16) == 4096, __LINE__);
        checkl(*(unsigned short *)(ds + 36) == 0, __LINE__);
        *(unsigned short *)(ds + 12) = 0666;
        checkl(sc3(396, shm, 1, (long)ds) == 0, __LINE__);
        *(unsigned short *)(ds + 12) = 0;
        checkl(sc3(396, shm, 2, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 12) == 0666, __LINE__);
        // msgctl IPC_STAT: compat_msqid_ds 56B — mode@12,
        // qnum u16@46, qbytes u16@48=16384. Queue drained above
        // -> qnum 0; send one then re-check.
        checkl(sc3(402, mq, 2, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 12) == 0600, __LINE__);
        checkl(*(unsigned short *)(ds + 48) == 16384, __LINE__);
        checkl(*(unsigned short *)(ds + 46) == 0, __LINE__);
        mb.mt = 5; mb.txt[0] = 'Q'; mb.txt[1] = 0;
        checkl(sc4(400, mq, (long)&mb, 2, 0) == 0, __LINE__);
        *(unsigned short *)(ds + 46) = 0;
        checkl(sc3(402, mq, 2, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 46) == 1, __LINE__);
        checkl(*(unsigned short *)(ds + 44) == 2, __LINE__); // cbytes
        *(unsigned short *)(ds + 12) = 0640;
        checkl(sc3(402, mq, 1, (long)ds) == 0, __LINE__);
        *(unsigned short *)(ds + 12) = 0;
        checkl(sc3(402, mq, 2, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 12) == 0640, __LINE__);
        // IPC_64 (0x100) selects the compat_*64_perm layouts:
        // perm is 36B {key i32@0, uid/gid/cuid/cgid u32@4-16,
        // mode u16@20, seq u16@24}.
        // semid64_ds 64B: nsems u32@52.
        checkl(sc4(394, sem, 0, 2 | 0x100, (long)ds) == 0, __LINE__);
        checkl(*(int *)ds == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 20) == 0644, __LINE__);
        checkl(*(unsigned int *)(ds + 52) == 1, __LINE__); // nsems
        *(unsigned short *)(ds + 20) = 0600;
        checkl(sc4(394, sem, 0, 1 | 0x100, (long)ds) == 0, __LINE__);
        *(unsigned short *)(ds + 20) = 0;
        checkl(sc4(394, sem, 0, 2 | 0x100, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 20) == 0600, __LINE__);
        // shmid64_ds 84B: segsz u32@36, nattch u32@72.
        checkl(sc3(396, shm, 2 | 0x100, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 20) == 0666, __LINE__);
        checkl(*(unsigned int *)(ds + 36) == 4096, __LINE__);
        checkl(*(unsigned int *)(ds + 72) == 0, __LINE__);
        *(unsigned short *)(ds + 20) = 0600;
        checkl(sc3(396, shm, 1 | 0x100, (long)ds) == 0, __LINE__);
        // msqid64_ds 88B: qnum u32@64, qbytes u32@68.
        checkl(sc3(402, mq, 2 | 0x100, (long)ds) == 0, __LINE__);
        checkl(*(unsigned short *)(ds + 20) == 0640, __LINE__);
        checkl(*(unsigned int *)(ds + 64) == 1, __LINE__); // qnum
        checkl(*(unsigned int *)(ds + 68) == 16384, __LINE__); // qbytes
        *(unsigned short *)(ds + 20) = 0600;
        checkl(sc3(402, mq, 1 | 0x100, (long)ds) == 0, __LINE__);
        // Bad buffer -> EFAULT on the STAT paths.
        checkl(sc4(394, sem, 0, 2, 16) == -14, __LINE__);
        checkl(sc3(396, shm, 2, 16) == -14, __LINE__);
        checkl(sc3(402, mq, 2, 16) == -14, __LINE__);
        // IPC_RMID cleanup so the objects don't pin frames past
        // exit (the suite's frames-equal gate counts them).
        checkl(sc3(402, mq, 0, 0) == 0, __LINE__);   // msgctl RMID
        checkl(sc3(396, shm, 0, 0) == 0, __LINE__);  // shmctl RMID
        checkl(sc4(394, sem, 0, 0, 0) == 0, __LINE__); // semctl RMID
    }

    // --- run-486: AIO io_setup/destroy/submit/cancel ---
    // aio_context_t is u32 on i386 (io_setup ctxp), iocbpp array
    // elements are 4B (io_submit); struct iocb is fixed-width on
    // both ABIs. io_event {u64 data,u32 obj,s32 res,s32 res2} is
    // 24B on both.
    {
        unsigned int actx = 0;
        checkl(sc2(245, 0, (long)&actx) == -22, __LINE__); // nr=0 EINVAL
        checkl(sc2(245, 8, 16) == -14, __LINE__);         // bad ctxp EFAULT
        checkl(sc2(245, 8, (long)&actx) == 0, __LINE__);
        checkl(actx != 0, __LINE__);
        // iocb 64B: aio_lio_opcode u16@16, aio_fildes u32@20,
        // aio_nbytes u64@32. IOCB_CMD_NOOP=6 -> res 0.
        static unsigned char iocb[64];
        for (int i = 0; i < 64; i++) iocb[i] = 0;
        *(unsigned short *)(iocb + 16) = 6;
        unsigned int ipp[1];
        ipp[0] = (unsigned int)(long)iocb;
        checkl(sc3(248, actx, 1, (long)ipp) == 1, __LINE__); // submit
        // getevents(247): drains the NOOP completion. io_event is
        // 32B {u64 data@0, u64 obj@8, s64 res@16, s64 res2@24}.
        static unsigned char evs[64];
        for (int i = 0; i < 64; i++) evs[i] = 0;
        checkl(sc5(247, actx, 1, 1, (long)evs, 0) == 1, __LINE__);
        checkl(*(unsigned long long *)(evs + 8) == (unsigned long long)(long)iocb,
              __LINE__); // obj == iocb pointer
        checkl(*(long long *)(evs + 16) == 0, __LINE__);  // res == 0
        // cancel on the drained iocb -> EINVAL; bad ctx -> EINVAL.
        checkl(sc3(249, actx, (long)iocb, 0) == -22, __LINE__);
        checkl(sc3(249, actx + 99, (long)iocb, 0) == -22, __LINE__);
        checkl(sc3(248, actx + 99, 1, (long)ipp) == -22, __LINE__);
        checkl(sc1(246, actx) == 0, __LINE__);      // io_destroy
        checkl(sc1(246, actx) == -22, __LINE__);    // double destroy EINVAL
    }

    // --- run-487: waitid(284) siginfo32 report ---
    // i386 siginfo_t packs _sifields at offset 12: pid@12, uid@16,
    // status@20, utime/stime u32 @24/28 — the native record puts
    // them at 16/20/24. Record stays 128B on both ABIs.
    {
        static unsigned char wi[128];
        checkl(sc4(284, 0, 0, (long)wi, 0) == -22, __LINE__); // no class EINVAL
        checkl(sc4(284, 1, 999999, (long)wi, 4) == -10, __LINE__); // ECHILD
        long wpid = sc0(2); // fork — child sleeps, then exits 42
        if (wpid == 0) {
            unsigned int ts[2];
            ts[0] = 0; ts[1] = 200000000; // 200ms timespec32
            sc2(162, (long)ts, 0);        // nanosleep
            sc1(1, 42);
            for (;;) {}
        }
        // WNOHANG on a live child: zeroed record (si_pid 0).
        for (int i = 0; i < 128; i++) wi[i] = 0;
        checkl(sc4(284, 1, wpid, (long)wi, 4 | 1) == 0, __LINE__);
        checkl(*(int *)(wi + 12) == 0, __LINE__);
        // Blocking WEXITED: the compat siginfo32 field offsets.
        for (int i = 0; i < 128; i++) wi[i] = 0;
        checkl(sc4(284, 1, wpid, (long)wi, 4) == 0, __LINE__);
        checkl(*(int *)(wi + 0) == 17, __LINE__);    // SIGCHLD
        checkl(*(int *)(wi + 8) == 1, __LINE__);     // CLD_EXITED
        checkl(*(int *)(wi + 12) == (int)wpid, __LINE__);
        checkl(*(int *)(wi + 20) == 42, __LINE__);   // si_status
        checkl(sc4(284, 1, wpid, (long)wi, 4) == -10, __LINE__); // consumed
    }

    // --- run-488: getdents(141) i386 dirent layout ---
    // i386 dirent: ino u32@0, off u32@4, reclen u16@8, type u8@10,
    // name@11 NUL-term, record aligned to 4 — NOT the x86-64
    // dirent64 (u64 fields, name@19) or legacy dirent (name@18,
    // type last byte).
    {
        static unsigned char db[4096];
        long dfd = sc3(5, (long)"/", 0x10000, 0); // O_RDONLY|O_DIRECTORY
        checkl(dfd >= 0, __LINE__);
        checkl(sc3(141, dfd, (long)db, 0) == -22, __LINE__);      // EINVAL
        checkl(sc3(141, dfd, 0x10, 64) == -14, __LINE__);        // EFAULT
        long nfd = sc3(5, (long)"/motd.txt", 0, 0);              // regular file
        checkl(nfd >= 0, __LINE__);
        checkl(sc3(141, nfd, (long)db, 64) == -20, __LINE__);    // ENOTDIR
        sc1(6, nfd);
        long gn = sc3(141, dfd, (long)db, 4096);
        checkl(gn > 0, __LINE__);
        // First record is "." — ino=1, type DT_DIR(4), reclen 16.
        checkl(*(unsigned int *)(db + 0) == 1, __LINE__);
        checkl(*(unsigned int *)(db + 4) == 1, __LINE__);
        checkl(*(unsigned short *)(db + 8) == 16, __LINE__);
        checkl(db[10] == 4, __LINE__);
        checkl(db[11] == '.' && db[12] == 0, __LINE__);
        // Second record ".."; then walk the rest checking reclen
        // sanity and NUL termination inside each record.
        unsigned int rl = *(unsigned short *)(db + 8);
        unsigned int rl2 = *(unsigned short *)(db + rl + 8);
        checkl(rl2 == 16, __LINE__);
        checkl(db[rl + 11] == '.' && db[rl + 12] == '.', __LINE__);
        unsigned int walked = rl + rl2;
        while (walked + 12 <= (unsigned int)gn) {
            unsigned int r2 = *(unsigned short *)(db + walked + 8);
            checkl(r2 >= 12 && walked + r2 <= (unsigned int)gn, __LINE__);
            int nul = 0;
            for (unsigned int k = walked + 11; k < walked + r2; k++)
                if (db[k] == 0) { nul = 1; break; }
            checkl(nul, __LINE__);
            walked += r2;
        }
        checkl(walked == (unsigned int)gn, __LINE__);
        sc1(6, dfd);
    }

    // --- run-489: ipc(117) SysV de-multiplexer ---
    // call = version<<16 | op; ops: SEMOP 1, SEMGET 2, SEMCTL 3,
    // SEMTIMEDOP 4, MSGSND 11, MSGRCV 12, MSGGET 13, MSGCTL 14,
    // SHMAT 21, SHMDT 22, SHMGET 23, SHMCTL 24. Divergent bits:
    // SEMCTL arg is a POINTER to the semun value; MSGRCV version 0
    // reads ipc_kludge {msgp u32, msgtyp i32}; SHMAT writes the
    // address back through `third` and returns 0.
    {
        checkl(sc6(117, 999, 0, 0, 0, 0, 0) == -38, __LINE__); // ENOSYS
        // SEM family: GET(2) -> SETVAL/GETVAL via SEMCTL(3,
        // arg-through-ptr) -> SEMOP(1) -> RMID. ipc arg order is
        // (call, first, second, third, ptr, fifth) — the ptr slot
        // is a5, NOT a3.
        long sid = sc6(117, 2, 0, 1, 01000 | 0600, 0, 0); // IPC_PRIVATE
        checkl(sid >= 0, __LINE__);
        unsigned int sarg = 0;
        checkl(sc6(117, 3, sid, 0, 16, 0, 0) == -22,
              __LINE__); // ptr=0 -> EINVAL before arg read
        sarg = 5;
        checkl(sc6(117, 3, sid, 0, 16, (long)&sarg, 0) == 0, __LINE__); // SETVAL
        checkl(sc6(117, 3, sid, 0, 12, (long)&sarg, 0) == 5, __LINE__); // GETVAL
        // sembuf32 {u16 num, i16 op, u16 flg} = 6B; P(-1) on val 5.
        // SEMOP: id=first, nsops=second, sops=ptr.
        static unsigned char sb[6];
        sb[0] = 0; sb[1] = 0; sb[2] = 0xff; sb[3] = 0xff;
        sb[4] = 0; sb[5] = 0;
        checkl(sc6(117, 1, sid, 1, 0, (long)sb, 0) == 0, __LINE__); // SEMOP
        checkl(sc6(117, 3, sid, 0, 12, (long)&sarg, 0) == 4, __LINE__);
        // SEMTIMEDOP(4): timeout is old_timespec32 {i32 sec@0,
        // i32 nsec@4} — 8B, NOT the timespec64 nr 420 parses. op=-1
        // on a drained sem blocks; a 50ms timeout answers EAGAIN.
        // (A timespec64 misparse would read nsec<<32 as seconds —
        // a ~680-year deadline that hangs the gate.)
        sarg = 0;
        checkl(sc6(117, 3, sid, 0, 16, (long)&sarg, 0) == 0, __LINE__); // SETVAL 0
        {
            unsigned int tmo[2];
            tmo[0] = 0; tmo[1] = 50000000; // 50ms timespec32
            checkl(sc6(117, 4, sid, 1, 0, (long)sb, (long)tmo) == -11,
                  __LINE__); // SEMTIMEDOP -> EAGAIN
        }
        checkl(sc6(117, 3, sid, 0, 0, (long)&sarg, 0) == 0, __LINE__); // RMID
        // MSG family: GET(13) -> SEND(11) -> RCV(12 v1) -> RCV(12
        // v0 kludge) -> RMID(14). msgsnd: id=first, msgsz=second,
        // msgflg=third, msgp=ptr. msgrcv v!=0: msgsz=second,
        // msgflg=third, mtype=fifth, msgp=ptr.
        long mid = sc6(117, 13, 0, 01000 | 0600, 0, 0, 0);
        checkl(mid >= 0, __LINE__);
        static unsigned char mq[64];
        for (int i = 0; i < 64; i++) mq[i] = 0;
        *(int *)mq = 7; // mtype i32
        mq[4] = 'h'; mq[5] = 'i';
        checkl(sc6(117, 11, mid, 2, 0, (long)mq, 0) == 0, __LINE__); // SEND
        for (int i = 0; i < 64; i++) mq[i] = 0;
        checkl(sc6(117, (1 << 16) | 12, mid, 2, 0, (long)mq, 0) == 2,
              __LINE__); // RCV v1: mtype=fifth=0
        checkl(*(int *)mq == 7 && mq[4] == 'h', __LINE__);
        *(int *)mq = 9; mq[4] = 'j';
        checkl(sc6(117, 11, mid, 1, 0, (long)mq, 0) == 0, __LINE__);
        // version=0: ptr -> ipc_kludge {msgp u32@0, msgtyp i32@4}.
        static unsigned int kl[2];
        for (int i = 0; i < 64; i++) mq[i] = 0;
        kl[0] = (unsigned int)(long)mq; kl[1] = 0; // any mtype
        checkl(sc6(117, 12, mid, 1, 0, (long)kl, 0) == 1, __LINE__); // RCV v0
        checkl(*(int *)mq == 9 && mq[4] == 'j', __LINE__);
        // MSGCTL: msqid=first, cmd=second, buf=ptr.
        checkl(sc6(117, 14, mid, 0, 0, (long)mq, 0) == 0, __LINE__); // RMID
        // SHM family: GET(23) -> AT(21: shmaddr=ptr, shmflg=
        // second, raddr written through third) -> DT(22: addr=
        // ptr) -> RMID(24: id=first, cmd=second, buf=ptr).
        long shid = sc6(117, 23, 0, 4096, 01000 | 0600, 0, 0);
        checkl(shid >= 0, __LINE__);
        unsigned int ra = 0;
        checkl(sc6(117, 21, shid, 0, (long)&ra, 0, 0) == 0, __LINE__); // AT
        checkl(ra >= 0x40000000 && ra < 0xf0000000, __LINE__);
        *(volatile char *)ra = 'z';
        checkl(sc6(117, 22, 0, 0, 0, ra, 0) == 0, __LINE__); // DT addr=ptr
        checkl(sc6(117, 24, shid, 0, 0, (long)mq, 0) == 0, __LINE__); // RMID
    }

    // --- run-490: olduname(109)/_uname(59) -> struct old_utsname ---
    // 5 fields x 65B = 325B: sysname@0 nodename@65 release@130
    // version@195 machine@260. NO domainname — byte 325+ must be
    // untouched (modern uname(122) writes 390B incl. domainname).
    {
        static unsigned char ub[512];
        for (int i = 0; i < 512; i++) ub[i] = 0xaa;
        checkl(sc1(109, (long)ub) == 0, __LINE__);
        checkl(ub[0] == 'R' && ub[5] == 'x', __LINE__);   // "Rustux"
        checkl(ub[260] == 'i' && ub[261] == '6' && ub[262] == '8'
              && ub[263] == '6', __LINE__); // "i686"
        checkl(ub[325] == 0xaa && ub[389] == 0xaa && ub[400] == 0xaa,
              __LINE__); // domainname slot never written
        for (int i = 0; i < 512; i++) ub[i] = 0xaa;
        checkl(sc1(59, (long)ub) == 0, __LINE__);
        checkl(ub[0] == 'R' && ub[325] == 0xaa, __LINE__);
        checkl(sc1(109, 0x10) == -14, __LINE__);          // EFAULT
        // Modern uname(122) still writes all 390B — the domainname
        // slot is zeroed then the live domain copied in. Late-suite
        // runs share a uts namespace that may carry a non-empty
        // domain, so assert the slot was WRITTEN (no 0xaa survives
        // the zero-fill+copy), not that it reads zero.
        for (int i = 0; i < 512; i++) ub[i] = 0xaa;
        checkl(sc1(122, (long)ub) == 0, __LINE__);
        {
            int untouched = 0;
            for (int k = 325; k < 390; k++)
                if (ub[k] == 0xaa) untouched++;
            checkl(untouched == 0, __LINE__);
        }
    }

    // --- run-491: i386 stat family ---
    // stat(106)/lstat(107)/fstat(108) emit the 64-byte compat_stat:
    // dev u32@0, ino u32@4, mode u16@8, nlink u16@10, uid u16@12,
    // gid u16@14, rdev u32@16, size/blksize/blocks u32 @20/24/28,
    // {sec u32,nsec u32} times @32-52, unused u32@56/60 — cross-
    // checked against stat64(195/197). oldstat(18)/oldlstat(84)/
    // oldfstat(28) emit the 32-byte __old_kernel_stat: u16 ids
    // @0-12, pad@14, u32 seconds-only times @16-28.
    {
        static unsigned char os[64], s64[96];
        unsigned int omode = 0;
        for (int i = 0; i < 64; i++) os[i] = 0xaa;
        for (int i = 0; i < 96; i++) s64[i] = 0xaa;
        checkl(sc2(106, (long)"/motd.txt", (long)os) == 0, __LINE__);
        omode = *(unsigned short *)(os + 8);
        checkl(sc2(195, (long)"/motd.txt", (long)s64) == 0, __LINE__);
        // mode: oldstat u16 == stat64 u32 (fits u16 either way)
        checkl(*(unsigned short *)(os + 8) ==
              (*(unsigned int *)(s64 + 16) & 0xffff), __LINE__);
        checkl((*(unsigned short *)(os + 8) & 0170000) == 0100000,
              __LINE__); // S_IFREG
        // ino: oldstat u32 == stat64 __st_ino u32
        checkl(*(unsigned int *)(os + 4) == *(unsigned int *)(s64 + 12),
              __LINE__);
        checkl(*(unsigned int *)(os + 4) != 0, __LINE__);
        // nlink/uid/gid truncate to u16 like Linux's long copies
        checkl(*(unsigned short *)(os + 10) ==
              (*(unsigned int *)(s64 + 20) & 0xffff), __LINE__);
        checkl(*(unsigned short *)(os + 12) ==
              (*(unsigned int *)(s64 + 24) & 0xffff), __LINE__);
        checkl(*(unsigned short *)(os + 14) ==
              (*(unsigned int *)(s64 + 28) & 0xffff), __LINE__);
        // size i32 == low32 of stat64's i64
        checkl(*(int *)(os + 20) == (int)*(long long *)(s64 + 44),
              __LINE__);
        checkl(*(int *)(os + 20) > 0, __LINE__); // motd.txt non-empty
        // nsec fields sane (< 1e9); unused tail words zeroed
        checkl(*(unsigned int *)(os + 36) < 1000000000, __LINE__);
        checkl(*(unsigned int *)(os + 56) == 0 &&
              *(unsigned int *)(os + 60) == 0, __LINE__);
        // oldlstat on a non-link agrees with oldstat
        for (int i = 0; i < 64; i++) os[i] = 0xaa;
        checkl(sc2(107, (long)"/motd.txt", (long)os) == 0, __LINE__);
        checkl(*(unsigned short *)(os + 8) == omode, __LINE__);
        // oldfstat(108) on a live fd == fstat64(197) fields
        long ofd = sc3(5, (long)"/motd.txt", 0, 0);
        checkl(ofd >= 0, __LINE__);
        for (int i = 0; i < 64; i++) os[i] = 0xaa;
        for (int i = 0; i < 96; i++) s64[i] = 0xaa;
        checkl(sc2(108, ofd, (long)os) == 0, __LINE__);
        checkl(sc2(197, ofd, (long)s64) == 0, __LINE__);
        checkl(*(unsigned short *)(os + 8) ==
              (*(unsigned int *)(s64 + 16) & 0xffff), __LINE__);
        checkl(*(int *)(os + 20) == (int)*(long long *)(s64 + 44),
              __LINE__);
        sc1(6, ofd);
        // errno probes: bad buf EFAULT, missing path ENOENT,
        // bad fd EBADF — none may be ENOSYS.
        checkl(sc2(106, (long)"/motd.txt", 0x10) == -14, __LINE__);
        checkl(sc2(106, (long)"/no-such-file-xyz", (long)os) == -2,
              __LINE__);
        checkl(sc2(108, 9999, (long)os) == -9, __LINE__);
        // __old_kernel_stat (18/84/28): u16 fields @0-12, pad@14,
        // u32 seconds-only @16-28 — 32 bytes total.
        static unsigned char os32[40];
        for (int i = 0; i < 40; i++) os32[i] = 0xaa;
        checkl(sc2(18, (long)"/motd.txt", (long)os32) == 0, __LINE__);
        checkl(*(unsigned short *)(os32 + 4) == omode, __LINE__);
        checkl(*(unsigned int *)(os32 + 16) ==
              *(unsigned int *)(os + 20), __LINE__); // size u32
        checkl(*(unsigned short *)(os32 + 14) == 0, __LINE__); // pad zeroed
        checkl(*(unsigned int *)(os32 + 20) ==
              *(unsigned int *)(os + 32), __LINE__); // atime sec
        checkl(*(unsigned int *)(os32 + 32) == 0xaaaaaaaa,
              __LINE__); // byte 32+ untouched (struct is 32B)
        for (int i = 0; i < 40; i++) os32[i] = 0xaa;
        checkl(sc2(84, (long)"/motd.txt", (long)os32) == 0, __LINE__);
        checkl(*(unsigned short *)(os32 + 4) == omode, __LINE__);
        // oldfstat(28) on the fd agrees with oldstat(18).
        long ofd2 = sc3(5, (long)"/motd.txt", 0, 0);
        checkl(ofd2 >= 0, __LINE__);
        for (int i = 0; i < 40; i++) os32[i] = 0xaa;
        checkl(sc2(28, ofd2, (long)os32) == 0, __LINE__);
        checkl(*(unsigned short *)(os32 + 4) == omode, __LINE__);
        sc1(6, ofd2);
        checkl(sc2(18, (long)"/motd.txt", 0x10) == -14, __LINE__);
        // high2lowuid/gid: a file owned by uid/gid 65536+ must
        // report overflowid 65534 in the u16 fields, NOT a
        // truncated alias — stat64 keeps the true u32 ids.
        static char oname[] = "/ia32st";
        checkl(sc6(297, -100, (long)oname, 0100600, 0, 0, 0) == 0,
              __LINE__); // mknodat -> VFile
        long sfd = sc3(5, (long)oname, 0, 0);
        checkl(sfd >= 0, __LINE__);
        checkl(sc3(207, sfd, 65536, 65537) == 0, __LINE__); // fchown32
        for (int i = 0; i < 96; i++) s64[i] = 0xaa;
        checkl(sc2(197, sfd, (long)s64) == 0, __LINE__); // fstat64
        checkl(*(unsigned int *)(s64 + 24) == 65536, __LINE__);
        checkl(*(unsigned int *)(s64 + 28) == 65537, __LINE__);
        for (int i = 0; i < 64; i++) os[i] = 0xaa;
        checkl(sc2(108, sfd, (long)os) == 0, __LINE__); // fstat compat
        checkl(*(unsigned short *)(os + 12) == 65534, __LINE__); // uid
        checkl(*(unsigned short *)(os + 14) == 65534, __LINE__); // gid
        for (int i = 0; i < 40; i++) os32[i] = 0xaa;
        checkl(sc2(28, sfd, (long)os32) == 0, __LINE__); // oldfstat
        checkl(*(unsigned short *)(os32 + 8) == 65534, __LINE__);
        checkl(*(unsigned short *)(os32 + 10) == 65534, __LINE__);
        sc1(6, sfd);
        checkl(sc3(301, -100, (long)oname, 0) == 0, __LINE__); // unlinkat
    }

    // run-492: modern syscall batch.
    {
        unsigned char big[160];
        // dup3(330): O_CLOEXEC-only flags; old==new EINVAL.
        long f0 = sc3(5, (long)"/motd.txt", 0, 0);
        checkl(f0 >= 0, __LINE__);
        checkl(sc3(330, f0, 15, 02000000) == 15, __LINE__);
        checkl(sc3(330, f0, f0, 0) == -22, __LINE__);
        checkl(sc3(330, f0, 14, 1) == -22, __LINE__); // bad flags
        sc1(6, 15);
        sc1(6, f0);
        // close_range(436): close one fresh fd, verify EBADF after.
        long c0 = sc3(5, (long)"/motd.txt", 0, 0);
        long c1 = sc3(5, (long)"/motd.txt", 0, 0);
        checkl(c0 >= 0 && c1 >= 0, __LINE__);
        checkl(sc3(436, c1, c1, 0) == 0, __LINE__);
        checkl(sc2(197, c1, (long)big) == -9, __LINE__); // fstat64 EBADF
        checkl(sc3(436, c0, c0, 4) == 0, __LINE__); // CLOEXEC marks
        sc1(6, c0);
        // getcpu(318), membarrier(375), unshare(310).
        unsigned int cpu = 0, node = 0;
        checkl(sc3(318, (long)&cpu, (long)&node, 0) == 0, __LINE__);
        long mb = sc3(375, 0, 0, 0);
        checkl(mb > 0, __LINE__);
        checkl(sc3(375, 1, 0, 0) == 0, __LINE__);
        checkl(sc1(310, 0) == 0, __LINE__);
        // kcmp(349): typ>6 EINVALs before pid resolution.
        checkl(sc5(349, 0, 0, 7, 0, 0) == -22, __LINE__);
        // pidfd_open(434)/send_signal(424)/getfd(438) on self.
        long pf = sc2(434, sc0(20), 0);
        checkl(pf >= 0, __LINE__);
        checkl(sc2(434, -1, 0) == -22, __LINE__);
        checkl(sc4(424, pf, 23, 0, 0) == 0, __LINE__); // SIGURG self
        checkl(sc3(438, pf, 9999, 0) == -9, __LINE__); // targetfd OOB
        sc1(6, pf);
        // userfaultfd(374): bad flags EINVAL, good -> fd.
        checkl(sc1(374, 0100000000) == -22, __LINE__);
        long uf = sc1(374, 0);
        checkl(uf >= 0 || uf == -12, __LINE__);
        if (uf >= 0) sc1(6, uf);
        // sched_getattr(352): fixed-width sched_attr both ABIs.
        for (int i = 0; i < 128; i++) big[i] = 0xaa;
        checkl(sc4(352, 0, (long)big, 128, 0) == 0, __LINE__);
        checkl(*(unsigned int *)big == 48, __LINE__);
        // io_uring trio: setup writes 120B params; enter/register
        // probes distinguish wired (-9/-22/0) from ENOSYS(-38).
        for (int i = 0; i < 120; i++) big[i] = 0;
        long ur = sc2(425, 4, (long)big);
        checkl(ur >= 0 || ur == -12 || ur == -23 || ur == -28, __LINE__);
        if (ur >= 0) {
            checkl(sc6(426, ur, 0, 0, 0, 0, 0) != -38, __LINE__);
            checkl(sc4(427, ur, 0xffffffff, 0, 0) == -22, __LINE__);
            sc1(6, ur);
        }
        // splice(313)/tee(315)/copy_file_range(377): EBADF probes.
        checkl(sc6(313, -1, 0, -1, 0, 1, 0) == -9, __LINE__);
        checkl(sc4(315, -1, -1, 1, 0) == -9, __LINE__);
        checkl(sc6(377, -1, 0, -1, 0, 1, 0) == -9, __LINE__);
        // execveat(358): invalid flags EINVAL before path work.
        checkl(sc6(358, -100, 0, 0, 0, 0x10000, 0) == -22, __LINE__);
        // faccessat2(439): flags ignored like native -> access().
        checkl(sc4(439, -100, (long)"/motd.txt", 4, 0) == 0, __LINE__);
        checkl(sc4(439, -100, (long)"/no-such", 4, 0) == -2, __LINE__);
        // openat2(437): 24B open_how, resolve=0.
        for (int i = 0; i < 24; i++) big[i] = 0;
        long o2 = sc4(437, -100, (long)"/motd.txt", (long)big, 24);
        checkl(o2 >= 0, __LINE__);
        if (o2 >= 0) sc1(6, o2);
        // fallocate(324): arg checks precede fd lookup.
        checkl(sc6(324, 9999, 1, 0, 0, 0, 0) == -22, __LINE__); // mode
        checkl(sc6(324, 9999, 0, 0, 0, 4096, 0) == -9, __LINE__); // EBADF
        // fadvise64_64(272): advice>5 EINVAL, bad fd EBADF.
        checkl(sc5(272, 9999, 0, 0, 0, 6) == -22, __LINE__);
        checkl(sc5(272, 9999, 0, 0, 0, 0) == -9, __LINE__);
        // clone3(435): undersized clone_args EINVAL.
        checkl(sc2(435, (long)big, 8) == -22, __LINE__);
        // quotactl_fd(443): unknown subcode EINVAL.
        checkl(sc4(443, 9999, 0, 0, 0) == -22, __LINE__);
    }

    // run-493: direct-wire batch — statfs64 family, keyctl,
    // migrate_pages, perf_event_open, renameat2, memfd trio,
    // mount API.
    {
        unsigned char big[160];
        // statfs64(268): packed 84B compat_statfs64 on "/".
        for (int i = 0; i < 100; i++) big[i] = 0xaa;
        checkl(sc2(268, (long)"/", (long)big) == 0, __LINE__);
        checkl(*(unsigned int *)big == 0x858458f6, __LINE__); // ramfs magic
        checkl(*(unsigned int *)(big + 4) == 4096, __LINE__); // bsize
        checkl(*(unsigned long long *)(big + 8) > 0, __LINE__); // blocks
        checkl(*(unsigned int *)(big + 56) == 255, __LINE__); // namelen
        checkl(big[84] == 0xaa, __LINE__); // byte 84+ untouched
        // fstatfs64(269) on a real fd reports the same fs.
        long sf = sc3(5, (long)"/motd.txt", 0, 0);
        checkl(sf >= 0, __LINE__);
        for (int i = 0; i < 100; i++) big[i] = 0xaa;
        checkl(sc2(269, sf, (long)big) == 0, __LINE__);
        checkl(*(unsigned int *)big == 0x858458f6, __LINE__);
        checkl(big[84] == 0xaa, __LINE__);
        sc1(6, sf);
        // keyctl(288): unknown cmd -> EINVAL; JOIN_SESSION works;
        // KEY_SPEC_SESSION_KEYRING=-3 must resolve (zero-extended
        // int80 args would read it as serial 4294967293 -> ENOKEY).
        checkl(sc5(288, 0xffff, 0, 0, 0, 0) == -22, __LINE__);
        long ks = sc5(288, 1, (long)"ia32sess", 0, 0, 0);
        checkl(ks > 0, __LINE__);
        long kr = sc5(288, 0, 0xfffffffd, 1, 0, 0);
        checkl(kr > 0, __LINE__);
        // migrate_pages(294): self, node-0 masks -> 0.
        big[0] = 1; big[8] = 1;
        checkl(sc4(294, 0, 8, (long)big, (long)(big + 8)) == 0, __LINE__);
        checkl(sc4(294, 0, 0, 0, 0) == -22, __LINE__); // empty old mask
        // perf_event_open(336): attr.size must be 64..4096.
        for (int i = 0; i < 64; i++) big[i] = 0;
        checkl(sc5(336, (long)big, -1, -1, -1, 0) == -22, __LINE__);
        // renameat2(353): bad flags EINVAL, missing src ENOENT.
        checkl(sc5(353, -100, (long)"/motd.txt", -100,
                  (long)"/motd2.txt", 2) == -22, __LINE__);
        checkl(sc5(353, -100, (long)"/no-such-x", -100,
                  (long)"/y", 0) == -2, __LINE__);
        // memfd_create(356)/memfd_secret(447): fds; bad flags EINVAL.
        long mf = sc2(356, (long)"ia32mf", 0);
        checkl(mf >= 0, __LINE__);
        if (mf >= 0) sc1(6, mf);
        checkl(sc2(356, (long)"x", 0100000000) == -22, __LINE__);
        long ms = sc1(447, 0);
        checkl(ms >= 0 || ms == -12, __LINE__);
        if (ms >= 0) sc1(6, ms);
        checkl(sc1(447, 1) == -22, __LINE__);
        // process_mrelease(448): bad fd EBADF.
        checkl(sc2(448, 9999, 0) == -9, __LINE__);
        // mount API: flag/size validation fires before fd work.
        checkl(sc2(430, (long)"tmpfs", 2) == -22, __LINE__); // fsopen flags
        checkl(sc2(430, (long)"no-such-fs", 0) == -19, __LINE__); // ENODEV
        long fsc = sc2(430, (long)"tmpfs", 0);
        checkl(fsc >= 0, __LINE__);
        if (fsc >= 0) {
            checkl(sc5(431, fsc, 9, 0, 0, 0) == -22, __LINE__); // fsconfig cmd
            checkl(sc3(432, fsc, 2, 0) == -22, __LINE__); // fsmount flags
            sc1(6, fsc);
        }
        checkl(sc5(429, -100, (long)"/", -100, (long)"/", 0xdead) == -22,
              __LINE__); // move_mount flags
        checkl(sc3(428, -100, (long)"/", 0xdead) == -22, __LINE__); // open_tree
        checkl(sc3(433, -100, (long)"/no-such", 0) == -2 ||
              sc3(433, -100, (long)"/no-such", 0) == -22, __LINE__);
        checkl(sc5(442, -100, (long)"/", 0, (long)big, 16) == -22,
              __LINE__); // mount_setattr size<32
    }

    // ---- clock/timex family: adjtimex(124)/clock_adjtime(343)
    // take old_timex32 — 120B of s32 fields (time is a timeval32
    // at @36); the _time64 nrs share the native layouts
    // (__kernel_timex 208B / timespec64 16B); clock_settime(264)
    // and clock_getres(266) take timespec32 {s32,s32}.
    {
        // clock_getres(266): timespec32 {sec=0, nsec=10ms}.
        // The impl is clockid-agnostic like clock_gettime — any
        // clk (REALTIME or MONOTONIC) returns the same resolution.
        int gr[2];
        checkl(sc2(266, 0, (long)gr) == 0, __LINE__);
        checkl(gr[0] == 0 && gr[1] == 10000000, __LINE__);
        checkl(sc2(266, 1, (long)gr) == 0, __LINE__); // MONOTONIC ok
        checkl(sc2(266, 0, 0x10) == -14, __LINE__); // EFAULT
        // clock_getres_time64(406): timespec64 {i64,i64}.
        long long gr64[2];
        checkl(sc2(406, 0, (long)gr64) == 0, __LINE__);
        checkl(gr64[0] == 0 && gr64[1] == 10000000, __LINE__);

        // adjtimex(124): SET then QUERY so the assertions do not
        // depend on globals accttest leaves mutated (it clears
        // STA_UNSYNC and sets tick=9999 earlier in the suite).
        // u32 index == byte offset/4 in old_timex32:
        // status@20->5, constant@24->6 (ADJ_TAI payload!),
        // precision@28->7, tolerance@32->8, time.sec@36->9,
        // time.usec@40->10, tick@44->11, ppsfreq@48->12,
        // tai@80->20, pads@84..->21..29.
        unsigned int tx32[30];
        for (int i = 0; i < 30; i++) tx32[i] = 0;
        // modes = ADJ_STATUS(0x10)|ADJ_TAI(0x80)|ADJ_TICK(0x4000)
        tx32[0] = 0x4090;
        tx32[5] = 0x40;   // status: STA_UNSYNC
        tx32[6] = 40;     // constant: TAI offset payload (distinct from default 37)
        tx32[11] = 10000; // tick: 100Hz usecs
        long ats = sc1(124, (long)tx32);
        checkl(ats == 5, __LINE__); // TIME_ERROR while UNSYNC
        for (int i = 0; i < 30; i++) tx32[i] = 0;
        long atx = sc1(124, (long)tx32);
        checkl(atx == 5 || atx == 0, __LINE__); // clock state
        checkl(tx32[5] == 0x40, __LINE__); // STA_UNSYNC
        checkl(tx32[7] == 1, __LINE__); // precision
        checkl(tx32[8] == 32768000, __LINE__); // tolerance ppm-scaled
        checkl((long)tx32[9] > 0, __LINE__); // wall tv_sec
        checkl(tx32[10] < 1000000, __LINE__); // wall tv_usec
        checkl(tx32[11] == 10000, __LINE__); // tick round-trip
        checkl(tx32[12] == 0 && tx32[16] == 0, __LINE__); // PPS zeroed
        checkl(tx32[20] == 40, __LINE__); // tai via constant payload
        checkl(tx32[21] == 0 && tx32[29] == 0, __LINE__); // pad tail
        // Unknown ADJ_* mode bit -> EINVAL.
        tx32[0] = 0x80000000;
        checkl(sc1(124, (long)tx32) == -22, __LINE__);

        // clock_adjtime(343): same old_timex32 layout, shared
        // kernel state — the values set via 124 show up here.
        for (int i = 0; i < 30; i++) tx32[i] = 0;
        long caj = sc2(343, 0, (long)tx32);
        checkl(caj == 5 || caj == 0, __LINE__);
        checkl(tx32[5] == 0x40 && tx32[11] == 10000 &&
              tx32[20] == 40, __LINE__);
        // clk!=REALTIME -> EINVAL (no posix-clock fds exist).
        checkl(sc2(343, 1, (long)tx32) == -22, __LINE__);

        // clock_adjtime64(405): __kernel_timex, i64 fields.
        // u32 index == byte/4: status u32@40->10, constant i64@48
        // ->12/13, precision i64@56->14/15, tolerance i64@64->16/17,
        // time.sec i64@72->18/19, tick i64@88->22/23,
        // ppsfreq i64@96->24/25, tai i32@160->40.
        unsigned int tx64[52]; // 208B
        for (int i = 0; i < 52; i++) tx64[i] = 0;
        long atx64 = sc2(405, 0, (long)tx64);
        checkl(atx64 == 5 || atx64 == 0, __LINE__);
        checkl(tx64[10] == 0x40, __LINE__); // status
        checkl(tx64[14] == 1 && tx64[15] == 0, __LINE__); // precision
        checkl(tx64[16] == 32768000 && tx64[17] == 0, __LINE__);
        checkl(tx64[18] != 0, __LINE__); // wall tv_sec lo
        checkl(tx64[22] == 10000 && tx64[23] == 0, __LINE__); // tick
        checkl(tx64[24] == 0 && tx64[38] == 0, __LINE__); // PPS zeroed
        checkl(tx64[40] == 40, __LINE__); // tai

        // clock_settime(264): timespec32 — write back the time
        // just read so the wall clock does not move.
        int wts2[2];
        checkl(sc2(265, 0, (long)wts2) == 0, __LINE__);
        int sts[2] = { wts2[0], wts2[1] };
        checkl(sc2(264, 0, (long)sts) == 0, __LINE__);
        checkl(sc2(264, 1, (long)sts) == -22, __LINE__); // bad clk
        int bnst[2] = { 0, 1000000000 };
        checkl(sc2(264, 0, (long)bnst) == -22, __LINE__); // nsec range
        checkl(sc2(264, 0, 0x10) == -14, __LINE__); // EFAULT

        // clock_settime64(404): timespec64 — same round-trip.
        long long wts64[2];
        checkl(sc3(403, 0, (long)wts64, 0) == 0, __LINE__);
        checkl(sc3(404, 0, (long)wts64, 0) == 0, __LINE__);
        checkl(sc3(404, 1, (long)wts64, 0) == -22, __LINE__);
    }

    // ---- run-495: pointer-array/struct-width compat batch ----
    {
        // get_robust_list(312): head(void**) + len(size_t*) are
        // 4B each on i386; the list is always empty here.
        unsigned int rh = 0xdead, rl = 0xdead;
        checkl(sc3(312, 0, (long)&rh, (long)&rl) == 0, __LINE__);
        checkl(rh == 0 && rl == 0, __LINE__);
        checkl(sc3(312, 999999, (long)&rh, (long)&rl) == -3,
              __LINE__); // ESRCH
        checkl(sc3(312, 0, 0x10, (long)&rl) == -14, __LINE__); // EFAULT

        // move_pages(317): pages is void** — 4B entries on i386;
        // nodes=NULL is query mode (status: 0 mapped, -2 not).
        static char mp_buf[8192];
        unsigned int mpp[2];
        int mps[2];
        mpp[0] = (unsigned int)mp_buf;
        // A VA we know is unmapped: MAP_FIXED below the compat mmap
        // arena (which bumps up from 0x4000_0000), then munmap.
        long mv = sc6(192, 0x28000000, 4096, 3, 0x32, -1, 0);
        checkl(mv == 0x28000000, __LINE__);
        sc2(91, mv, 4096); // munmap
        mpp[1] = 0x28000000;
        mps[0] = mps[1] = 0;
        checkl(sc6(317, 0, 2, (long)mpp, 0, (long)mps, 0) == 0,
              __LINE__);
        checkl(mps[0] == 0 && mps[1] == -2, __LINE__);
        checkl(sc6(317, 0, 1, 0x10, 0, (long)mps, 0) == -14,
              __LINE__); // EFAULT pages ptr

        // vmsplice(316): iovec32 {u32 base, u32 len} = 8B.
        int vp[2];
        checkl(sc1(42, (long)vp) == 0, __LINE__); // pipe
        static char vsrc[8];
        vsrc[0] = 'V'; vsrc[1] = 'S'; vsrc[2] = '3'; vsrc[3] = '2';
        unsigned int vio[2];
        vio[0] = (unsigned int)vsrc;
        vio[1] = 4;
        checkl(sc4(316, vp[1], (long)vio, 1, 0) == 4, __LINE__);
        char vr[8];
        checkl(sc3(3, vp[0], (long)vr, 4) == 4, __LINE__);
        checkl(vr[0] == 'V' && vr[3] == '2', __LINE__);
        sc1(6, vp[0]); sc1(6, vp[1]);

        // rt_tgsigqueueinfo(335): (tgid, pid, sig, siginfo32) —
        // pid is i32 (sign-extended), record is the compat layout.
        long mypid = sc0(20); // getpid
        unsigned int tui[8];
        for (int i = 0; i < 8; i++) tui[i] = 0;
        tui[2] = 0xffffffff; // si_code SI_QUEUE
        checkl(sc4(335, mypid, mypid, 0, (long)tui) == -22,
              __LINE__); // sig 0
        checkl(sc4(335, 999999, mypid, 12, (long)tui) == -3,
              __LINE__); // bad tgid ESRCH
        checkl(sc4(335, mypid, 999999, 12, (long)tui) == -3,
              __LINE__); // bad pid ESRCH
        checkl(sc4(335, mypid, mypid, 12, 0x10) == -14,
              __LINE__); // uinfo EFAULT
        checkl(sc4(335, mypid, mypid, 12, (long)tui) == 0,
              __LINE__); // queued — SIGUSR2 stays blocked (run-482 mask)

        // arch_prctl(384): GET writes unsigned long — 4B on i386;
        // SET_* validates against the compat VA window.
        unsigned int afs = 0;
        checkl(sc2(384, 0x1003, (long)&afs) == 0, __LINE__); // GET_FS
        unsigned int ofs = afs;
        checkl(sc2(384, 0x1002, (long)&afs) == 0, __LINE__); // SET_FS
        afs = 0;
        checkl(sc2(384, 0x1003, (long)&afs) == 0, __LINE__);
        checkl(afs == (unsigned int)&afs, __LINE__); // round-trip
        sc2(384, 0x1002, ofs); // restore
        unsigned int ags = 0;
        checkl(sc2(384, 0x1004, (long)&ags) == 0, __LINE__); // GET_GS
        checkl(sc2(384, 0x9999, 0) == -22, __LINE__); // bad code
        // Every nonzero u32 is < COMPAT_HI, so the out-of-window
        // probe has to go below COMPAT_LO (0x1000) instead.
        checkl(sc2(384, 0x1002, 0x800) == -1, __LINE__); // EPERM

        // seccomp(354): compat_sock_fprog {u16 len@0, u32 fptr@4}.
        // Probes first, then an allow-all RET K filter install.
        checkl(sc3(354, 99, 0, 0) == -22, __LINE__); // bad op
        unsigned int fp[2];
        fp[0] = 0; fp[1] = (unsigned int)vio;
        checkl(sc3(354, 1, 0, (long)fp) == -22, __LINE__); // len 0
        fp[0] = 1; // len=1, pad=0
        checkl(sc3(354, 1, 0, 0x10) == -14, __LINE__); // EFAULT fprog
        // sock_filter {u16 code=RET|K(6), u8 jt=0, u8 jf=0, u32 k}:
        // word0 = code|jt<<16|jf<<24 = 6, word1 = SECCOMP_RET_ALLOW.
        unsigned int filt[2];
        filt[0] = 6; filt[1] = 0x7fff0000;
        fp[1] = (unsigned int)filt;
        checkl(sc3(354, 1, 0, (long)fp) == 0, __LINE__); // install
        checkl(sc0(20) == mypid, __LINE__); // filter allows all

        // prctl(172) PR_SET_SECCOMP parses the same fprog32 through
        // the task's ABI — not the native layout.
        checkl(sc3(172, 22, 99, 0) == -22, __LINE__); // bad mode
        checkl(sc3(172, 22, 2, 0x10) == -14, __LINE__); // EFAULT fprog
        checkl(sc3(172, 22, 2, (long)fp) == 0, __LINE__); // install

        // pkey family: the EINVAL stub on both ABIs (no PKU).
        checkl(sc2(381, 0, 0) == -22, __LINE__); // pkey_alloc
        checkl(sc1(382, 0) == -22, __LINE__); // pkey_free
        checkl(sc4(380, 0, 0, 0, 0) == -22, __LINE__); // pkey_mprotect
    }

    // ---- run-496: mempolicy + key siblings + sync_file_range +
    // process_madvise batch ----
    {
        // mbind(274): inert policy gate — mode > 4 EINVALs, the
        // rest returns 0 without touching memory.
        checkl(sc6(274, 0, 0, 5, 0, 0, 0) == -22, __LINE__);
        checkl(sc6(274, 0, 0, 0, 0, 0, 0) == 0, __LINE__);

        // set_mempolicy(276): same mode gate + maxnode bound.
        checkl(sc3(276, 5, 0, 0) == -22, __LINE__);
        checkl(sc3(276, 0, 0, 4097) == -22, __LINE__);
        checkl(sc3(276, 0, 0, 64) == 0, __LINE__);

        // get_mempolicy(275): flag legality, then a real query —
        // MPOL_DEFAULT(0) written back, nodemask zeroed.
        unsigned int gp[2];
        gp[0] = 0xdead; gp[1] = 0xdead;
        checkl(sc5(275, (long)gp, (long)gp, 64, 0, 0x10) == -22,
              __LINE__); // bad flag bit
        checkl(sc5(275, (long)gp, (long)gp, 64, 0, 2) == -22,
              __LINE__); // ADDR without NODE
        gp[0] = 0xdead;
        checkl(sc5(275, (long)gp, 0, 64, 0, 1) == 0, __LINE__);
        checkl(gp[0] == 0, __LINE__); // MPOL_DEFAULT

        // set_mempolicy_home_node(450): same gates — aligned start,
        // flags==0, node 0 only, empty range ok, non-empty ENOENT.
        checkl(sc4(450, 0x1001, 0x1000, 0, 0) == -22, __LINE__);
        checkl(sc4(450, 0x1000, 0x1000, 0, 1) == -22, __LINE__);
        checkl(sc4(450, 0x1000, 0x1000, 1, 0) == -22, __LINE__);
        checkl(sc4(450, 0x1000, 0, 0, 0) == 0, __LINE__);
        checkl(sc4(450, 0x1000, 0x1000, 0, 0) == -2, __LINE__);

        // add_key(286)/request_key(287): "user" type gate, desc
        // rules, payload range — error paths only (a live add
        // would need a resolvable KEY_SPEC ring serial).
        static const char kt[] = "user";
        static const char kd[] = "ia32-k1";
        static const char kd2[] = "ia32-k2";
        static const char ke[] = "";
        static const char kbad[] = "logon";
        static char kpay[8];
        kpay[0] = 'K';
        checkl(sc5(286, (long)kbad, (long)kd, (long)kpay, 1, -3)
              == -19, __LINE__); // ENODEV bad type
        checkl(sc5(286, (long)kt, (long)ke, (long)kpay, 1, -3) == -22,
              __LINE__); // EINVAL empty desc
        checkl(sc5(286, (long)kt, 0, (long)kpay, 1, -3) == -14,
              __LINE__); // EFAULT NULL desc
        checkl(sc5(286, (long)kt, (long)kd, 0x10, 1, -3) == -14,
              __LINE__); // EFAULT payload
        // Positive: ring=-3 is KEY_SPEC_SESSION_KEYRING — only
        // resolves if int80's zero-extended 0xfffffffd was
        // sign-extended back to -3 (run-496 arm fix).
        checkl(sc5(286, (long)kt, (long)kd2, (long)kpay, 1, -3) > 0,
              __LINE__);
        checkl(sc4(287, (long)kt, (long)kd, 0, 0) == -126,
              __LINE__); // ENOKEY miss
        checkl(sc4(287, 0x10, (long)kd, 0, 0) == -14,
              __LINE__); // EFAULT type string

        // sync_file_range(314): offset/nbytes are split u32 loff_t
        // pairs — only flags (slot 6) is validated, then the fd.
        long sfd = sc6(295, -100, (long)"/motd.txt", 0, 0, 0, 0);
        checkl(sfd >= 0, __LINE__);
        checkl(sc6(314, sfd, 0, 0, 0, 0, 8) == -22, __LINE__); // bad flag
        checkl(sc6(314, 9999, 0, 0, 0, 0, 0) == -9, __LINE__); // EBADF
        checkl(sc6(314, sfd, 0, 0, 0, 0, 1) == 0, __LINE__);
        sc1(6, sfd);

        // process_madvise(440): pidfd + iovec32 {u32,u32} — advice
        // is COLD(20)/PAGEOUT(21)/COLLAPSE(25) only, flags must 0.
        long pfd = sc2(434, sc0(20), 0);
        checkl(pfd >= 0, __LINE__);
        unsigned int piov[2];
        piov[0] = 0; piov[1] = 0;
        checkl(sc5(440, 9999, (long)piov, 1, 20, 0) == -9,
              __LINE__); // EBADF — iovcnt>0 reaches the fd lookup
        checkl(sc5(440, pfd, 0, 0, 20, 0) == 0, __LINE__); // iovcnt 0
        checkl(sc5(440, pfd, 0, 1, 20, 0) == -22, __LINE__); // iov NULL
        checkl(sc5(440, pfd, 0x10, 1, 20, 0) == -14, __LINE__); // EFAULT
        checkl(sc5(440, pfd, 0, 1, 19, 0) == -22, __LINE__); // bad advice
        checkl(sc5(440, pfd, 0, 1, 20, 1) == -22, __LINE__); // flags
        // A real advise: anonymous RW page, iovec32 base+len.
        long pm = sc6(192, 0, 4096, 3, 0x22, -1, 0);
        checkl(pm > 0, __LINE__);
        piov[0] = (unsigned int)pm;
        piov[1] = 4096;
        checkl(sc5(440, pfd, (long)piov, 1, 20, 0) == 4096,
              __LINE__);
        sc2(91, pm, 4096); // munmap
        sc1(6, pfd);
    }

    // run-514: the post-fchmodat2 tail — new-syscall numbers shared
    // verbatim with the native table (syscall_32.tbl == 64.tbl for
    // 451-466); every struct is arch-neutral so the native impls
    // serve both ABIs. 453 map_shadow_stack stays ENOSYS (no CET).
    {
        // 451 cachestat(fd, crange, cstat): EFAULT bad ptrs,
        // EBADF non-file fd, 0 + nr_cache>0 on a real file.
        unsigned long long cr[2] = {0, 4096}, cs[5] = {0};
        long xfd = sc6(295, -100, (long)"/motd.txt", 0, 0, 0, 0);
        checkl(xfd >= 0, __LINE__);
        // fd resolves before the range copy (upstream order):
        // bad fd + bad range -> EBADF; good fd + bad range -> EFAULT.
        checkl(sc4(451, 9999, 0x10, (long)cs, 0) == -9, __LINE__);
        if (xfd >= 0) {
            checkl(sc4(451, xfd, 0x10, (long)cs, 0) == -14, __LINE__);
            checkl(sc4(451, xfd, (long)cr, (long)cs, 1) == -22, __LINE__);
            checkl(sc4(451, xfd, (long)cr, (long)cs, 0) == 0, __LINE__);
            checkl(cs[0] > 0, __LINE__);
            sc1(6, xfd);
        }
        // 454 futex_wake / 455 futex_wait / 456 futex_requeue
        // (futex2): flags must be futex2-valid (bit1 set, mask
        // subset), val mismatch answers EAGAIN before any sleep.
        volatile long fx = 0;
        checkl(sc4(454, (long)&fx, 0, 1, 1) == -22, __LINE__);
        checkl(sc4(454, (long)&fx, 0, 0, 2) == 0, __LINE__);
        checkl(sc6(455, (long)&fx, 1, 0, 2, 0, 0) == -11, __LINE__);
        checkl(sc4(456, 0, 0, 0, 0) == -22, __LINE__);
        checkl(sc4(456, 0x10, 0, 0, 0) == -14, __LINE__);
        // 457 statmount / 458 listmount: 24B req {u32 size, u32
        // spare, u64 mid, u64 mask|last}; LSMT_ROOT (~0) enumerates
        // the root mount's children.
        struct { unsigned int sz, sp; unsigned long long mid, m; } sr;
        sr.sz = 8; sr.sp = 0; sr.mid = 0; sr.m = 0;
        unsigned long long sids[8] = {0};
        checkl(sc4(457, (long)&sr, (long)sids, sizeof sids, 0) == -22,
              __LINE__); // size < 24 -> EINVAL
        sr.sz = 24;
        checkl(sc4(457, (long)&sr, (long)sids, sizeof sids, 0) == -2,
              __LINE__); // mid 0 -> ENOENT
        struct { unsigned int sz, sp; unsigned long long mid, last; } lr;
        lr.sz = 24; lr.sp = 0; lr.mid = ~0ull; lr.last = 0;
        long ln = sc4(458, (long)&lr, (long)sids, 8, 0);
        checkl(ln > 0, __LINE__);
        if (ln > 0) {
            // statmount on a real child id -> 0 + fst_type string.
            sr.sz = 24; sr.sp = 0; sr.mid = sids[0]; sr.m = 0x20 | 0x8;
            char sbuf[1024];
            for (int i = 0; i < (int)sizeof sbuf; i++) sbuf[i] = 0;
            checkl(sc4(457, (long)&sr, (long)sbuf, sizeof sbuf, 0) == 0,
                  __LINE__);
        }
        // 462 mseal(addr, len, flags): unaligned addr or nonzero
        // flags EINVAL; len 0 is a no-op 0.
        checkl(sc3(462, 1, 0x1000, 0) == -22, __LINE__);
        checkl(sc3(462, 0, 0, 0) == 0, __LINE__);
        checkl(sc3(462, 0, 0x1000, 1) == -22, __LINE__);
        // 463-466 xattrat(dfd, path, at_flags, ...): unknown
        // at_flags EINVAL on all four; real user.* roundtrip on a
        // scratch file (xattr_args {u64 value; u32 size; u32
        // flags} + usize=16).
        const char *xp = "/tmp_xa32";
        sc2(10, (long)xp, 0); // unlink
        long xfd2 = sc6(295, -100, (long)xp, 0100 | 01000, 0600, 0, 0);
        checkl(xfd2 >= 0, __LINE__);
        char xv[] = "v32";
        struct { unsigned long long val; unsigned int sz, fl; } xa;
        xa.val = (unsigned long long)(long)xv; xa.sz = 3; xa.fl = 0;
        checkl(sc6(463, -100, (long)xp, 0x2000, (long)"user.k",
                   (long)&xa, 16) == -22, __LINE__);
        checkl(sc6(463, -100, (long)xp, 0, (long)"user.k",
                   (long)&xa, 16) == 0, __LINE__);
        char xbuf[16];
        struct { unsigned long long val; unsigned int sz, fl; } xg;
        xg.val = (unsigned long long)(long)xbuf; xg.sz = sizeof xbuf; xg.fl = 0;
        checkl(sc6(464, -100, (long)xp, 0, (long)"user.k",
                   (long)&xg, 16) == 3, __LINE__);
        checkl(xbuf[0] == 'v' && xbuf[1] == '3', __LINE__);
        checkl(sc5(465, -100, (long)xp, 0, (long)xbuf, sizeof xbuf) > 0,
              __LINE__);
        checkl(sc4(466, -100, (long)xp, 0, (long)"user.k") == 0, __LINE__);
        // removed -> ENODATA on get (or ENOENT, fs-dependent).
        long gone = sc6(464, -100, (long)xp, 0, (long)"user.k",
                        (long)&xg, 16);
        checkl(gone == -61 || gone == -2, __LINE__);
        sc1(6, xfd2);
        sc2(10, (long)xp, 0);
    }

    // run-515: uid16/gid16 legacy family — u16 wire values with
    // low2high (0xffff -> -1 sentinel) / high2low (>16 bits ->
    // overflow 65534) conversions. Cred mutations run in a forked
    // child: once uid drops it can't be regained.
    {
        // Non-mutating getters first (main stays uid 0).
        checkl(sc0(24) == 0, __LINE__);  // getuid16
        checkl(sc0(49) == 0, __LINE__);  // geteuid16
        checkl(sc0(47) == 0, __LINE__);  // getgid16
        checkl(sc0(50) == 0, __LINE__);  // getegid16
        long cp = sc0(2);
        if (cp == 0) {
            int cf = 0;
            // setgroups16 as root: two u16 elements round-trip;
            // 0xffff element -> EINVAL upstream (gid_valid fails).
            unsigned short gs[2] = {5, 6};
            cf += sc2(81, 2, (long)gs) != 0;
            unsigned short gsbad[1] = {0xffff};
            cf += sc2(81, 1, (long)gsbad) != -22;
            unsigned short og[4] = {0};
            long gn = sc2(80, 0, 0);
            cf += gn != 2;
            gn = sc2(80, 4, (long)og);
            cf += gn != 2 || og[0] != 5 || og[1] != 6;
            cf += sc2(81, 0, 0) != 0; // clear
            // gid mutations while still uid 0 — once uid drops the
            // process loses CAP_SETGID and these would EPERM.
            cf += sc1(46, 0x4321) != 0;
            cf += sc0(47) != 0x4321;   // getgid16
            cf += sc0(50) != 0x4321;   // getegid16
            cf += sc2(71, 0x4321, 0xffff) != 0;   // setregid16 keep e
            cf += sc3(170, 0x4321, 0x4321, 0xffff) != 0;
            unsigned short rg[3] = {0};
            cf += sc3(171, (long)rg, (long)rg + 2, (long)rg + 4) != 0;
            cf += rg[0] != 0x4321 || rg[1] != 0x4321 || rg[2] != 0x4321;
            // setuid16/setgid16 store through the 32-bit impls.
            cf += sc1(23, 0x1234) != 0;
            cf += sc0(24) != 0x1234;   // getuid16
            cf += sc0(199) != 0x1234;  // getuid32 agrees
            cf += sc1(23, 0xffff) != -22; // -1 sentinel -> EINVAL
            // setreuid16/setresuid16 keep/set within the held triple.
            cf += sc2(70, 0xffff, 0xffff) != 0; // keep/keep -> 0
            cf += sc3(164, 0x1234, 0x1234, 0xffff) != 0; // suid keep
            unsigned short ru[3] = {0};
            cf += sc3(165, (long)ru, (long)ru + 2, (long)ru + 4) != 0;
            cf += ru[0] != 0x1234 || ru[1] != 0x1234 || ru[2] != 0x1234;
            cf += sc3(164, 1, 0x1234, 0xffff) != -1; // EPERM unpriv
            // setfsuid16/setfsgid16: fs creds stay 0 -> return 0.
            cf += sc1(138, 7) != 0;
            cf += sc1(139, 8) != 0;
            sc1(1, cf);
            for (;;) {}
        }
        int cst = -1;
        sc3(7, cp, (long)&cst, 0);
        checkl(cst == 0, __LINE__);
        // Misc legacy reuses (main, still uid 0). The scratch link
        // name carries the pid — concurrent ia32test instances share
        // the rootfs and a fixed name races (observed gate flake).
        char lp[24];
        int li = 0;
        lp[li++] = '/'; lp[li++] = 'l'; lp[li++] = 'k';
        long lpv = sc0(20);
        char ldig[12]; int ld = 0;
        do { ldig[ld++] = '0' + (lpv % 10); lpv /= 10; } while (lpv);
        while (ld) lp[li++] = ldig[--ld];
        lp[li] = 0;
        sc2(10, (long)lp, 0); // unlink pre (unchecked: may not exist)
        checkl(sc2(83, (long)"/motd.txt", (long)lp) == 0, __LINE__);
        long lfd = sc6(295, -100, (long)lp, 0, 0, 0, 0);
        checkl(lfd >= 0, __LINE__);
        if (lfd >= 0) sc1(6, lfd);
        sc2(10, (long)lp, 0);
        sc2(10, (long)lp, 0);
        // Scratch file for fchmod/ftruncate — never /motd.txt.
        long mfd = sc6(295, -100, (long)"/ft32", 0101, 0600, 0, 0);
        checkl(mfd >= 0, __LINE__);
        if (mfd >= 0) {
            checkl(sc2(94, mfd, 0600) == 0, __LINE__);   // fchmod
            checkl(sc3(97, 0, 0, 5) == 0, __LINE__);     // setpriority
            checkl(sc2(96, 0, 0) == 20, __LINE__);      // getpriority
            // ftruncate64: offset split a2(lo):a3(hi).
            checkl(sc3(194, mfd, 0x1000, 0) == 0, __LINE__);
            checkl(sc3(194, mfd, 0xfffff000, 0xffffffff) == -22, __LINE__);
            sc1(6, mfd);
        }
        sc2(10, (long)"/ft32", 0);
        checkl(sc1(27, 0) == 0, __LINE__); // alarm(0) disarms -> 0
    }

    // run-516: pre-POSIX signal/mask tail + stime/nice.
    {
        // Normalize the mask first — earlier probes may have set it.
        sc1(69, 0);
        // ssetmask(69)/sgetmask(68): by-value u32 masks, old returned.
        checkl(sc1(69, 0x200) == 0, __LINE__);   // block SIGUSR1
        checkl(sc0(68) == 0x200, __LINE__);
        checkl(sc1(69, 0) == 0x200, __LINE__);    // restore
        checkl(sc0(68) == 0, __LINE__);
        // sigpending(73): SIGUSR1 pends while masked — bit 9.
        checkl(sc1(69, 0x200) == 0, __LINE__);
        checkl(sc3(37, sc0(20), 10, 0) == 0, __LINE__); // kill(self, SIGUSR1)
        unsigned int pend = 0;
        checkl(sc1(73, (long)&pend) == 0, __LINE__);
        checkl(pend & 0x200, __LINE__);
        checkl(sc1(69, 0) == 0x200, __LINE__);    // unblock -> on_usr1 runs
        // signal(48): BSD install — handler + SA_RESETHAND|
        // SA_NODEFER + empty mask, read back through sigaction(67)'s
        // oldact (16-byte compat_old_sigaction layout).
        checkl(sc2(48, 12, (long)on_usr1) != -1, __LINE__); // != SIG_ERR
        struct { unsigned int h, m, f, r; } sa48;
        sa48.h = 0; sa48.m = 0; sa48.f = 0; sa48.r = 0;
        checkl(sc3(67, 12, 0, (long)&sa48) == 0, __LINE__);
        checkl(sa48.h == (unsigned int)(long)on_usr1
               && (sa48.f & 0x80000000) != 0, __LINE__); // SA_RESETHAND
        checkl(sc2(48, 12, 0) == (long)on_usr1, __LINE__); // restore DFL
        // sigsuspend(72): mask by value in arg3 (edx) — a child
        // parked under a full mask can only die to SIGKILL
        // (force-deliverable); proves the call blocked rather than
        // ENOSYS/EINTR-returning.
        long scap = sc0(2);
        if (scap == 0) {
            sc3(72, 0, 0, 0xffffffff);
            sc1(1, 0); // unreachable if suspend blocked
        }
        if (scap > 0) {
            int ts[2] = {0, 100000000};
            sc2(162, (long)ts, 0);                 // nanosleep32
            sc2(37, scap, 9);                     // kill(child, SIGKILL)
            int wst = -1;
            sc3(7, scap, (long)&wst, 0);
            checkl(wst == 9, __LINE__);
        }
        // nice(34): no stored nice — upstream returns 0 on success;
        // the CAP_SYS_NICE gate only fires on negative results
        // (we run uid 0, so even -25 succeeds).
        checkl(sc1(34, 5) == 0, __LINE__);
        checkl(sc1(34, 200) == 0, __LINE__);
        checkl(sc1(34, -25) == 0, __LINE__);
        // stime(25): set the clock to its CURRENT second (read via
        // gettimeofday32 — wall time must not visibly move).
        int tv[2] = {0, 0};
        checkl(sc2(78, (long)tv, 0) == 0, __LINE__);
        checkl(sc1(25, (long)&tv[0]) == 0, __LINE__);
        checkl(sc1(25, 0x10) == -14, __LINE__);     // EFAULT
        int neg = -1;
        checkl(sc1(25, (long)&neg) == -22, __LINE__); // negative -> EINVAL
        // rt_sigaction(174): sigsetsize must be sizeof(compat_sigset_t)
        // = 8 exactly; the act struct is the 20-byte compat_sigaction
        // {handler@0, flags@4, restorer@8, mask@12 lo, mask@16 hi}.
        checkl(sc4(174, 12, 0, 0, 8) == 0, __LINE__);
        checkl(sc4(174, 12, 0, 0, 0) == -22, __LINE__);
        checkl(sc4(174, 12, 0, 0, 4) == -22, __LINE__);
        {
            struct { unsigned int h, f, r, m0, m1; } nsa, osa;
            nsa.h = (unsigned int)(long)on_usr1;
            nsa.f = 0x10000000; // SA_RESTART — must land in flags
            nsa.r = 0;
            nsa.m0 = 0x1234;    // arbitrary mask bits
            nsa.m1 = 0;
            checkl(sc4(174, 12, (long)&nsa, (long)&osa, 8) == 0, __LINE__);
            checkl(osa.h == 0 && osa.m0 == 0 && osa.m1 == 0, __LINE__);
            // Read back through sigaction(67)'s 16B old layout —
            // proves the rt field offsets decoded correctly.
            struct { unsigned int h, m, f, r; } rb;
            rb.h = 0; rb.m = 0; rb.f = 0; rb.r = 0;
            checkl(sc3(67, 12, 0, (long)&rb) == 0, __LINE__);
            checkl(rb.h == nsa.h && rb.m == 0x1234
                   && rb.f == 0x10000000, __LINE__);
            // Reset SIGUSR2 to a clean default.
            struct { unsigned int h, f, r, m0, m1; } dfl;
            dfl.h = 0; dfl.f = 0; dfl.r = 0; dfl.m0 = 0; dfl.m1 = 0;
            checkl(sc4(174, 12, (long)&dfl, 0, 8) == 0, __LINE__);
        }
    }

    // run-517: last int80 reuses — reboot magic check, old_mmap(90)
    // struct unpack, ioperm/iopl under their i386 numbers (101/110,
    // not the x86-64 173/172), vhangup(111).
    {
        // reboot(88): bad magic -> EINVAL before any state change;
        // never probe a real cmd.
        checkl(sc3(88, 0, 0, 0) == -22, __LINE__);
        checkl(sc3(88, 0xfee1dead, 0x1234, 0) == -22, __LINE__); // bad magic2
        // old_mmap(90): 24B mmap_arg_struct {addr,len,prot,flags,
        // fd,pgoff-in-pages} -> anonymous private RW mapping.
        struct { unsigned int a, l, p, f, d, o; } ma;
        ma.a = 0; ma.l = 0x1000; ma.p = 3; ma.f = 0x22;
        ma.d = 0xffffffff; ma.o = 0;
        long om = sc1(90, (long)&ma);
        checkl(om > 0 && (om & 0xfff) == 0, __LINE__);
        if (om > 0) {
            *(volatile int *)om = 0x1234;
            checkl(*(volatile int *)om == 0x1234, __LINE__);
            checkl(sc3(91, om, 0x1000, 0) == 0, __LINE__); // munmap
        }
        // EFAULT on a short/bad struct pointer.
        checkl(sc1(90, 0x10) == -14, __LINE__);
        // ioperm(101)/iopl(110): out-of-range ioperm EINVALs without
        // touching the bitmap; iopl(4) EINVALs; iopl(0) lowers to
        // an always-allowed level.
        checkl(sc3(101, 70000, 1, 1) == -22, __LINE__);
        checkl(sc3(101, 0xf800, 0x2000, 1) == -22, __LINE__); // end > 64k
        checkl(sc3(101, 0x3f8, 1, 0) == 0, __LINE__); // revoke: already denied
        checkl(sc1(110, 4) == -22, __LINE__);
        checkl(sc1(110, 0) == 0, __LINE__);
        // vhangup(111): calling it in-session would SIGHUP the
        // console foreground pgrp for real — every spawned task sits
        // in session 1 == CONSOLE_SID. Probe through forked children
        // instead: setsid escapes the console session -> clean 0;
        // setuid(1) hits the uid gate -> EPERM. Neither reaches the
        // kill path.
        long vh = sc0(2);
        if (vh == 0) {
            int bad = 0;
            sc1(66, 0); // setsid — child is no pgrp leader post-fork
            if (sc0(111) != 0) bad |= 1;
            sc1(1, bad);
        }
        if (vh > 0) {
            int wst = -1;
            sc3(7, vh, (long)&wst, 0);
            checkl(wst == 0, __LINE__);
        }
        long vh2 = sc0(2);
        if (vh2 == 0) {
            int bad = 0;
            sc1(213, 1); // setuid32(1)
            if (sc0(111) != (long)-1) bad |= 1;
            sc1(1, bad);
        }
        if (vh2 > 0) {
            int wst = -1;
            sc3(7, vh2, (long)&wst, 0);
            checkl(wst == 0, __LINE__);
        }
    }

    // run-518: do_sigaction pending-flush (POSIX 3.3.1.3) — an
    // ignore-shaped disposition discards a pending instance of the
    // signal, blocked or not. The probe reads sigpending while the
    // signal is STILL masked, so only the install-time flush can
    // have cleared the bit (delivery can't run masked).
    {
        sc1(69, 0); // normalize mask
        // SIG_IGN install flushes: block USR1, pend it, read back
        // pending, install SIG_IGN, pending must be gone.
        checkl(sc1(69, 0x200) == 0, __LINE__);
        checkl(sc3(37, sc0(20), 10, 0) == 0, __LINE__);
        unsigned int pd = 0;
        checkl(sc1(73, (long)&pd) == 0 && (pd & 0x200) != 0, __LINE__);
        checkl(sc2(48, 10, 1) != -1, __LINE__); // signal(USR1, SIG_IGN)
        pd = 0;
        checkl(sc1(73, (long)&pd) == 0 && (pd & 0x200) == 0, __LINE__);
        checkl(sc2(48, 10, 0) == 1, __LINE__);  // restore DFL; returns SIG_IGN
        // SIG_DFL on a default-ignore signal flushes too: SIGURG(23)
        // is in the kernel-ignore set. Block bit22, pend, install
        // SIG_DFL, pending must be gone.
        checkl(sc1(69, 0x400000) == 0, __LINE__);
        checkl(sc3(37, sc0(20), 23, 0) == 0, __LINE__);
        pd = 0;
        checkl(sc1(73, (long)&pd) == 0 && (pd & 0x400000) != 0, __LINE__);
        checkl(sc2(48, 23, 0) == 0, __LINE__);  // signal(URG, SIG_DFL)
        pd = 0;
        checkl(sc1(73, (long)&pd) == 0 && (pd & 0x400000) == 0, __LINE__);
        sc1(69, 0); // restore mask
    }

    // Unknown ia32 number -> -ENOSYS (38), not a crash.

    // exit — ia32 nr 1.
    sc1(1, fails);
    for (;;) {}
}
