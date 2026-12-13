// utssystest — /proc/sys/kernel/{hostname,domainname} per UTS namespace (run-612).
// Proves the sysctl file view of the UTS namespace: read/write of
// hostname + domainname through /proc/sys/kernel, the fixed uname
// strings (ostype/osrelease/version), getdents of /proc/sys and
// /proc/sys/kernel, the non-root EACCES gate, and UTS-ns isolation
// of the file view. The write semantics are upstream
// kernel/sysctl.c _proc_do_string: scan to first NUL/'\n', truncate
// to 64 chars (no EINVAL), empty write is a no-op, the OFD position
// is ignored (whole value replaced), read appends '\n' when the
// caller buffer had room. Live-recorded on host Linux where the
// container allowed it (stat modes, reads, dents, sethostname
// edges); the write cases could not be recorded live — this host
// mounts /proc/sys read-only and refuses fresh proc mounts — so
// they are asserted here from the upstream source (see the record
// log ~/workspace/rustux-team/uts-namespaces-record.log).
// Prints one "R: ..." line per observation for diffing against
// the host oracle; exit code = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <stdarg.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

#define CLONE_NEWUTS 0x04000000
#ifndef SYS_getdents64
#define SYS_getdents64 217
#endif
struct dent64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; };

static void rlog(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    printf("R: "); vprintf(fmt, ap); printf("\n"); fflush(stdout);
    va_end(ap);
}

static int xunshare(int f) { return syscall(272, f); }

// Whole-file read into out (NUL-terminated); returns byte count or -errno.
static int rdf(const char *p, char *out, size_t cap) {
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, out, cap - 1);
    int e = errno;
    close(fd);
    if (n < 0) return -e;
    out[n] = 0;
    return (int)n;
}

// Single write() to the path (fresh O_WRONLY fd); returns bytes or -errno.
static long wrf(const char *p, const char *s, size_t n) {
    int fd = open(p, O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t w = write(fd, s, n);
    int e = errno;
    close(fd);
    return w < 0 ? -e : w;
}

static int dir_has_all(const char *path, const char **want, int nw) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 0;
    char buf[2048];
    int seen[8] = {0};
    for (;;) {
        long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (n <= 0) break;
        for (long o = 0; o < n;) {
            struct dent64 *d = (void *)(buf + o);
            for (int i = 0; i < nw && i < 8; i++)
                if (!seen[i] && !strcmp(d->name, want[i])) seen[i] = 1;
            o += d->reclen;
        }
    }
    close(fd);
    for (int i = 0; i < nw && i < 8; i++) if (!seen[i]) return 0;
    return 1;
}

static void show(const char *p) {
    struct stat st;
    int r = stat(p, &st);
    char b[256];
    int n = rdf(p, b, sizeof b);
    rlog("file %s stat=%d mode=%04o size=%lld read=%d [%s]", p, r,
         r == 0 ? (unsigned)(st.st_mode & 07777) : 0,
         r == 0 ? (long long)st.st_size : -1, n, n >= 0 ? b : "?");
}

static void unm(char *n, char *d) {
    struct utsname u; uname(&u);
    strcpy(n, u.nodename); strcpy(d, u.domainname);
}

static int waitkid(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) < 0) return -1;
    return st;
}

int main(void) {
    char b[256], n[65], d[65];

    // Private UTS copy first: sibling suite tasks sethostname on
    // the shared boot slot — our probes must not observe theirs
    // (same warning as nstest.c).
    check(xunshare(CLONE_NEWUTS) == 0);
    unm(n, d);
    rlog("init uname nodename=[%s] domainname=[%s] (boot copy, not asserted)", n, d);

    // ---- stat modes + fixed strings -------------------------------
    show("/proc/sys/kernel/hostname");
    show("/proc/sys/kernel/domainname");
    show("/proc/sys/kernel/ostype");
    show("/proc/sys/kernel/osrelease");
    show("/proc/sys/kernel/version");
    struct stat st;
    check(stat("/proc/sys/kernel/hostname", &st) == 0 && (st.st_mode & 07777) == 0644);
    check(stat("/proc/sys/kernel/domainname", &st) == 0 && (st.st_mode & 07777) == 0644);
    check(stat("/proc/sys/kernel/ostype", &st) == 0 && (st.st_mode & 07777) == 0444);
    check(stat("/proc/sys/kernel/osrelease", &st) == 0 && (st.st_mode & 07777) == 0444);
    check(stat("/proc/sys/kernel/version", &st) == 0 && (st.st_mode & 07777) == 0444);
    check(stat("/proc/sys/kernel/hostname", &st) == 0 && st.st_size == 0);
    check(rdf("/proc/sys/kernel/ostype", b, sizeof b) > 0 && strcmp(b, "Rustux\n") == 0);
    check(rdf("/proc/sys/kernel/osrelease", b, sizeof b) > 0 && strcmp(b, "0.1.0\n") == 0);
    check(rdf("/proc/sys/kernel/version", b, sizeof b) > 0 && strcmp(b, "rustux kernel\n") == 0);

    // ---- getdents --------------------------------------------------
    const char *syswant[] = { "kernel" };
    const char *kwant[] = { "hostname", "domainname", "ostype", "osrelease", "version" };
    check(dir_has_all("/proc/sys", syswant, 1));
    check(dir_has_all("/proc/sys/kernel", kwant, 5));
    rlog("dents /proc/sys has kernel; /proc/sys/kernel has all five");

    // ---- write with trailing newline --------------------------------
    check(wrf("/proc/sys/kernel/hostname", "sys-host\n", 9) == 9);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 9 && strcmp(b, "sys-host\n") == 0);
    unm(n, d);
    check(strcmp(n, "sys-host") == 0);
    rlog("after write 'sys-host\\n': file=[%s] uname=[%s]", b, n);

    // ---- write without newline --------------------------------------
    check(wrf("/proc/sys/kernel/hostname", "plain", 5) == 5);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 6 && strcmp(b, "plain\n") == 0);

    // ---- small-buffer read: value only, no newline appended --------
    { int fd = open("/proc/sys/kernel/hostname", O_RDONLY);
      check(fd >= 0);
      char rb[8] = {0};
      ssize_t rn = read(fd, rb, 4);
      check(rn == 4 && memcmp(rb, "plai", 4) == 0);
      close(fd); }

    // ---- empty write is a no-op --------------------------------------
    { int fd = open("/proc/sys/kernel/hostname", O_WRONLY);
      check(fd >= 0);
      ssize_t w = write(fd, "", 0);
      check(w == 0);
      close(fd); }
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 6 && strcmp(b, "plain\n") == 0);

    // ---- newline-only write empties the name -------------------------
    check(wrf("/proc/sys/kernel/hostname", "\n", 1) == 1);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 1 && strcmp(b, "\n") == 0);
    unm(n, d);
    check(strcmp(n, "") == 0);
    rlog("after newline-only: file=[\\n] uname empty");

    // ---- 64 chars ok, 65 truncate to 64 (no EINVAL) -----------------
    char c64[65], c65[66];
    memset(c64, 'a', 64); c64[64] = 0;
    memset(c65, 'b', 65); c65[65] = 0;
    check(wrf("/proc/sys/kernel/hostname", c64, 64) == 64);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 65 && strlen(b) == 65);
    check(wrf("/proc/sys/kernel/hostname", c65, 65) == 65);
    int rn = rdf("/proc/sys/kernel/hostname", b, sizeof b);
    check(rn == 65 && b[0] == 'b' && b[64] == '\n');
    rlog("after 65-char write: read=%d (64 stored + newline)", rn);
    char c64n[66]; memcpy(c64n, c64, 64); c64n[64] = '\n'; c64n[65] = 0;
    check(wrf("/proc/sys/kernel/hostname", c64n, 65) == 65);
    rn = rdf("/proc/sys/kernel/hostname", b, sizeof b);
    check(rn == 65 && b[0] == 'a' && b[64] == '\n');
    rlog("after 64 chars + newline: read=%d", rn);

    // ---- embedded newline stops the value ----------------------------
    check(wrf("/proc/sys/kernel/hostname", "x\ny\n", 4) == 4);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 2 && strcmp(b, "x\n") == 0);
    unm(n, d);
    check(strcmp(n, "x") == 0);
    rlog("after embedded-nl: file=[%s] uname=[%s]", b, n);

    // ---- second write replaces the first ------------------------------
    check(wrf("/proc/sys/kernel/hostname", "first\n", 6) == 6);
    check(wrf("/proc/sys/kernel/hostname", "second\n", 7) == 7);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 7 && strcmp(b, "second\n") == 0);

    // ---- same-fd O_RDWR write then read -------------------------------
    { int fd = open("/proc/sys/kernel/hostname", O_RDWR);
      check(fd >= 0);
      ssize_t w = write(fd, "samefd\n", 7);
      check(w == 7);
      check(lseek(fd, 0, SEEK_SET) == 0);
      char rb[64] = {0};
      ssize_t rrn = read(fd, rb, sizeof rb - 1);
      check(rrn == 7 && strcmp(rb, "samefd\n") == 0);
      close(fd); }

    // ---- pwrite at a nonzero offset replaces the whole value ---------
    { int fd = open("/proc/sys/kernel/hostname", O_RDWR);
      check(fd >= 0);
      check(write(fd, "base\n", 5) == 5);
      ssize_t w = pwrite(fd, "ZZ", 2, 1);
      check(w == 2);
      check(lseek(fd, 0, SEEK_SET) == 0);
      char rb[64] = {0};
      ssize_t rrn = read(fd, rb, sizeof rb - 1);
      check(rrn == 3 && strcmp(rb, "ZZ\n") == 0);
      close(fd); }

    // ---- pread does not move the OFD position --------------------------
    { int fd = open("/proc/sys/kernel/hostname", O_RDONLY);
      check(fd >= 0);
      char rb[64] = {0};
      ssize_t rrn = pread(fd, rb, 2, 0);
      check(rrn == 2 && memcmp(rb, "ZZ", 2) == 0);
      check(lseek(fd, 0, SEEK_CUR) == 0);
      close(fd); }

    // ---- O_TRUNC open (echo > file style) ------------------------------
    { int fd = open("/proc/sys/kernel/hostname", O_WRONLY | O_TRUNC);
      check(fd >= 0);
      check(write(fd, "trunc\n", 6) == 6);
      close(fd); }
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 6 && strcmp(b, "trunc\n") == 0);

    // ---- domainname via /proc -------------------------------------------
    check(wrf("/proc/sys/kernel/domainname", "nisdom\n", 7) == 7);
    check(rdf("/proc/sys/kernel/domainname", b, sizeof b) == 7 && strcmp(b, "nisdom\n") == 0);
    unm(n, d);
    check(strcmp(d, "nisdom") == 0);
    rlog("after domainname write: file=[%s] uname-domain=[%s]", b, d);

    // ---- read-only leaves: writable open refused -------------------------
    // Rustux answers EROFS at the proc-arm wall (generated files are
    // read-only like the archive); upstream would answer EACCES on
    // the 0444 mode — documented divergence, same wall as /proc/version.
    { int fd = open("/proc/sys/kernel/ostype", O_WRONLY);
      check(fd == -1 && errno == EROFS);
      if (fd >= 0) close(fd); }
    { int fd = open("/proc/sys/kernel/hostname", O_RDONLY);
      check(fd >= 0);
      ssize_t w = write(fd, "x", 1);
      check(w == -1 && errno == EBADF);
      close(fd); }

    // ---- non-root: writable open EACCES, read open ok ----------------------
    pid_t p = fork();
    if (p == 0) {
        setgid(1000); setuid(1000);
        int fd = open("/proc/sys/kernel/hostname", O_WRONLY);
        if (!(fd == -1 && errno == EACCES)) _exit(10);
        if (fd >= 0) close(fd);
        fd = open("/proc/sys/kernel/hostname", O_RDONLY);
        if (fd < 0) _exit(11);
        close(fd);
        // non-root write through a passed fd would be EPERM, but
        // the open gate already denies it; nothing more to prove.
        _exit(0);
    }
    check(waitkid(p) == 0);

    // ---- child UTS ns isolation via /proc/sys -------------------------------
    check(wrf("/proc/sys/kernel/hostname", "parent-ns\n", 10) == 10);
    pid_t q = fork();
    if (q == 0) {
        if (xunshare(CLONE_NEWUTS) != 0) _exit(4);
        char cb[256];
        if (rdf("/proc/sys/kernel/hostname", cb, sizeof cb) != 10
            || strcmp(cb, "parent-ns\n") != 0) _exit(5);
        if (wrf("/proc/sys/kernel/hostname", "child-ns\n", 9) != 9) _exit(6);
        if (rdf("/proc/sys/kernel/hostname", cb, sizeof cb) != 9
            || strcmp(cb, "child-ns\n") != 0) _exit(7);
        char cn[65], cd[65];
        unm(cn, cd);
        _exit(strcmp(cn, "child-ns") == 0 ? 0 : 8);
    }
    check(waitkid(q) == 0);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 10 && strcmp(b, "parent-ns\n") == 0);
    unm(n, d);
    check(strcmp(n, "parent-ns") == 0);
    rlog("parent after child: file=[%s] uname=[%s] (expect parent-ns)", b, n);

    // ---- sethostname edges (syscall baseline) --------------------------------
    char big[66]; memset(big, 'z', 65); big[65] = 0;
    check(sethostname(big, 65) == -1 && errno == EINVAL);
    check(sethostname("", 0) == 0);
    check(rdf("/proc/sys/kernel/hostname", b, sizeof b) == 1 && strcmp(b, "\n") == 0);
    rlog("after sethostname(0): file=[\\n]");

    printf("utssystest: %d failures, done\n", fails);
    return fails;
}
