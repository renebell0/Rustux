// idmaptest — /proc identity surface (namespaces plan, rung 0):
//   /proc/<pid>/status real Uid/Gid + Cap* lines (collapsed cap model)
//   /proc/<pid>/uid_map + gid_map: init-userns identity map (read)
//   /proc/<pid>/setgroups: "allow" (read)
//   writes to the three map files -> EPERM; modes 0644 vs status 0444
//   a setuid/setgid child sees its real ids in status, caps unchanged
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

struct dent64 { uint64_t ino; int64_t off; uint16_t reclen; uint8_t type; char name[]; };

// Does getdents64 on `path` yield every name in `want`?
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

static int read_all(const char *path, char *buf, size_t n) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t r = fread(buf, 1, n - 1, f);
    buf[r] = 0;
    fclose(f);
    return (int)r;
}

// Parse one "Key:\t..." line of numbers out of a status snapshot.
static int status_uids(const char *st, unsigned *r, unsigned *e,
                       unsigned *s, unsigned *f) {
    const char *p = strstr(st, "Uid:\t");
    if (!p) return 0;
    return sscanf(p + 5, "%u %u %u %u", r, e, s, f) == 4;
}

static int status_gids(const char *st, unsigned *r, unsigned *e,
                       unsigned *s, unsigned *f) {
    const char *p = strstr(st, "Gid:\t");
    if (!p) return 0;
    return sscanf(p + 5, "%u %u %u %u", r, e, s, f) == 4;
}

static int status_cap(const char *st, const char *key, unsigned long long *v) {
    char pat[16];
    snprintf(pat, sizeof pat, "%s:\t", key);
    const char *p = strstr(st, pat);
    if (!p) return 0;
    return sscanf(p + strlen(pat), "%llx", v) == 1;
}

static int write_fails_eperm(const char *path, const char *data) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return 0;
    errno = 0;
    ssize_t w = write(fd, data, strlen(data));
    int e = errno;
    close(fd);
    return w == -1 && e == EPERM;
}

int main(void) {
    char st[2048], buf[128];
    struct stat sb;
    unsigned r, e, s, f;
    unsigned long long cap;
    uid_t ru, eu, su;
    gid_t rg, eg, sg;

    // ---- A: status Uid/Gid match the live credential triples ----
    check(read_all("/proc/self/status", st, sizeof st) > 0);
    check(getresuid(&ru, &eu, &su) == 0);
    check(status_uids(st, &r, &e, &s, &f));
    check(r == (unsigned)ru && e == (unsigned)eu && s == (unsigned)su
          && f == (unsigned)eu);
    check(getresgid(&rg, &eg, &sg) == 0);
    check(status_gids(st, &r, &e, &s, &f));
    check(r == (unsigned)rg && e == (unsigned)eg && s == (unsigned)sg
          && f == (unsigned)eg);

    // ---- B: Cap* lines report the collapsed full-set model ----
    check(status_cap(st, "CapInh", &cap) && cap == 0);
    check(status_cap(st, "CapPrm", &cap) && cap == 0x1ffffffffffULL);
    check(status_cap(st, "CapEff", &cap) && cap == 0x1ffffffffffULL);
    check(status_cap(st, "CapBnd", &cap) && cap == 0x1ffffffffffULL);
    check(status_cap(st, "CapAmb", &cap) && cap == 0);

    // ---- C: identity maps + setgroups, byte-exact ----
    check(read_all("/proc/self/uid_map", buf, sizeof buf) > 0);
    check(strcmp(buf, "         0          0 4294967295\n") == 0);
    check(read_all("/proc/self/gid_map", buf, sizeof buf) > 0);
    check(strcmp(buf, "         0          0 4294967295\n") == 0);
    check(read_all("/proc/self/setgroups", buf, sizeof buf) > 0);
    check(strcmp(buf, "allow\n") == 0);

    // ---- D: modes — map files 0644 (writable open), status 0444 ----
    check(stat("/proc/self/uid_map", &sb) == 0
          && (sb.st_mode & 0777) == 0644);
    check(stat("/proc/self/gid_map", &sb) == 0
          && (sb.st_mode & 0777) == 0644);
    check(stat("/proc/self/setgroups", &sb) == 0
          && (sb.st_mode & 0777) == 0644);
    check(stat("/proc/self/status", &sb) == 0
          && (sb.st_mode & 0777) == 0444);

    // ---- E: enumeration — the three leaves exist under self + task ----
    {
        const char *want[] = { "uid_map", "gid_map", "setgroups" };
        check(dir_has_all("/proc/self", want, 3));
        char tpath[64];
        snprintf(tpath, sizeof tpath, "/proc/self/task/%d",
                 (int)syscall(SYS_gettid));
        check(dir_has_all(tpath, want, 3));
    }

    // ---- F: writes fail closed with EPERM (init map is fixed) ----
    check(write_fails_eperm("/proc/self/uid_map", "0 0 1"));
    check(write_fails_eperm("/proc/self/gid_map", "0 0 1"));
    check(write_fails_eperm("/proc/self/setgroups", "deny"));

    // ---- G: a setuid/setgid child sees its real ids; the caps
    // follow the setuid fixup (upstream cap_emulate_setxuid rules
    // 1-2: root -> all-nonzero clears permitted AND effective;
    // host probe: CapPrm 0, CapEff 0 after setuid(1000)). The old
    // "caps unchanged" expectation was the collapsed model (no
    // fixup) and is wrong per upstream — run-613 gate 1.
    {
        int pfd[2];
        check(pipe(pfd) == 0);
        pid_t c = fork();
        check(c >= 0);
        if (c == 0) {
            int cf = 0;
            close(pfd[0]);
            if (setgid(1000) != 0) cf++;
            if (setuid(1000) != 0) cf++;
            char cst[2048], cbuf[128];
            if (read_all("/proc/self/status", cst, sizeof cst) <= 0) cf++;
            unsigned cr, ce, cs, cfu;
            if (!status_uids(cst, &cr, &ce, &cs, &cfu)) cf++;
            else if (cr != 1000 || ce != 1000 || cs != 1000 || cfu != 1000) cf++;
            if (!status_gids(cst, &cr, &ce, &cs, &cfu)) cf++;
            else if (cr != 1000 || ce != 1000 || cs != 1000 || cfu != 1000) cf++;
            unsigned long long ccap;
            if (!status_cap(cst, "CapEff", &ccap) || ccap != 0) cf++;
            if (!status_cap(cst, "CapPrm", &ccap) || ccap != 0) cf++;
            if (read_all("/proc/self/uid_map", cbuf, sizeof cbuf) <= 0) cf++;
            else if (strcmp(cbuf, "         0          0 4294967295\n") != 0) cf++;
            // EPERM is not a root-only artifact: the dropped child
            // gets the same answer on a write attempt.
            if (!write_fails_eperm("/proc/self/uid_map", "0 0 1")) cf++;
            (void)!write(pfd[1], &cf, 1);
            close(pfd[1]);
            _exit(0);
        }
        close(pfd[1]);
        int got = 0;
        check(read(pfd[0], &got, 1) == 1);
        check(got == 0);
        close(pfd[0]);
        int wst;
        check(waitpid(c, &wst, 0) == c);
        check(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    }

    printf("idmaptest: %d failures, done\n", fails);
    return fails;
}
