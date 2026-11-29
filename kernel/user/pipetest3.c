// pipetest3: heavy pipe-integrity stress — 256KB streams through a
// pipe in varying chunk shapes with byte-exact verification, hunting
// the data loss that truncates dpkg's tar stream mid-extraction.
// libc-free raw syscalls: small enough to fit the nearly-full esp.
#define SYS_read 0
#define SYS_write 1
#define SYS_pipe 22
#define SYS_close 3
#define SYS_fork 57
#define SYS_wait4 61
#define SYS_nanosleep 35
#define SYS_exit_group 231

static long sc3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return r;
}
static long sc1(long n, long a) { return sc3(n, a, 0, 0); }
static long sc2(long n, long a, long b) { return sc3(n, a, b, 0); }

static int fails;
static void say(const char *s) {
    int n = 0;
    while (s[n]) n++;
    sc3(SYS_write, 1, (long)s, n);
}
static void saynum(const char *tag, long v, const char *tail) {
    char buf[80];
    int i = 0;
    while (*tag) buf[i++] = *tag++;
    if (v < 0) { buf[i++] = '-'; v = -v; }
    char tmp[24];
    int t = 0;
    if (!v) tmp[t++] = '0';
    while (v) { tmp[t++] = '0' + (v % 10); v /= 10; }
    while (t) buf[i++] = tmp[--t];
    while (*tail) buf[i++] = *tail++;
    buf[i] = 0;
    say(buf);
}
static void check(int ok, const char *what) {
    say("pipetest3: ");
    say(what);
    say(ok ? " ok\n" : " FAIL\n");
    if (!ok) fails++;
}

static unsigned char genbyte(int i) {
    return (unsigned char)((i * 31 + i / 7) & 0xff);
}

#define TOTAL (256 * 1024)

static int roundtrip(int wchunk, int rchunk, int burst) {
    int pipefd[2];
    if (sc1(SYS_pipe, (long)pipefd) != 0) return -1;
    long pid = sc1(SYS_fork, 0);
    if (pid == 0) {
        sc1(SYS_close, pipefd[0]);
        static unsigned char wbuf[8192];
        int pos = 0;
        while (pos < TOTAL) {
            int n = wchunk;
            if (n > TOTAL - pos) n = TOTAL - pos;
            if (n > 8192) n = 8192;
            for (int i = 0; i < n; i++) wbuf[i] = genbyte(pos + i);
            int off = 0;
            while (off < n) {
                long w = sc3(SYS_write, pipefd[1], (long)(wbuf + off), n - off);
                if (w <= 0) sc1(SYS_exit_group, 2);
                off += w;
            }
            pos += n;
            if (burst && (pos % 16384) == 0) {
                long ts[2] = {0, 1000000};
                sc2(SYS_nanosleep, (long)ts, 0);
            }
        }
        sc1(SYS_close, pipefd[1]);
        sc1(SYS_exit_group, 0);
    }
    sc1(SYS_close, pipefd[1]);
    static unsigned char rbuf[4096];
    int pos = 0, bad = 0;
    for (;;) {
        int want = rchunk < 4096 ? rchunk : 4096;
        long n = sc3(SYS_read, pipefd[0], (long)rbuf, want);
        if (n == 0) break;
        if (n < 0) { bad = -1; break; }
        for (long i = 0; i < n; i++) {
            if (rbuf[i] != genbyte(pos + i)) { bad = pos + i + 1; break; }
        }
        if (bad) break;
        pos += n;
    }
    sc1(SYS_close, pipefd[0]);
    int st = 0;
    sc3(SYS_wait4, pid, (long)&st, 0);
    if (bad != 0) return -2;
    return pos == TOTAL ? 0 : 1;
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "    andq $-16, %rsp\n"
    "    call c_main\n"
);

void c_main(void) {
    static const int shapes[6][3] = {
        {4096, 4096, 0}, {8192, 4096, 0}, {4096, 1024, 0},
        {1024, 4096, 1}, {8192, 65536, 1}, {512, 2048, 1},
    };
    int badrounds = 0, trunc = 0, corrupt = 0;
    for (int s = 0; s < 6; s++) {
        for (int r = 0; r < 10; r++) {
            int rc = roundtrip(shapes[s][0], shapes[s][1], shapes[s][2]);
            if (rc == 1) trunc++;
            else if (rc == -2) corrupt++;
            else if (rc != 0) badrounds++;
        }
    }
    check(trunc == 0, "no truncated streams");
    check(corrupt == 0, "no corrupted streams");
    check(badrounds == 0, "no io errors");
    saynum("pipetest3: trunc=", trunc, "");
    saynum(" corrupt=", corrupt, "");
    saynum(" bad=", badrounds, "\n");
    saynum("pipetest3: ", fails, " failures, done\n");
    sc1(SYS_exit_group, fails);
}
