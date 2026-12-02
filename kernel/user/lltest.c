// lltest — Landlock ABI v1 proof: create_ruleset/add_rule/
// restrict_self validation ladder + PATH_BENEATH enforcement.
// The sandboxed child restricts itself to lltest_a/ and proves
// in-scope ops pass while out-of-scope ops answer EACCES; the
// parent stays unrestricted throughout.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/syscall.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("lltest: %-44s ok\n", msg); \
    else { printf("lltest: %-44s FAIL\n", msg); fails++; } \
} while (0)

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule         445
#define SYS_landlock_restrict_self    446
#endif

// ABI v1 fs rights (bits 0..=12).
#define LL_EXECUTE      (1ULL << 0)
#define LL_WRITE_FILE   (1ULL << 1)
#define LL_READ_FILE    (1ULL << 2)
#define LL_READ_DIR     (1ULL << 3)
#define LL_REMOVE_DIR   (1ULL << 4)
#define LL_REMOVE_FILE  (1ULL << 5)
#define LL_MAKE_CHAR    (1ULL << 6)
#define LL_MAKE_DIR     (1ULL << 7)
#define LL_MAKE_REG     (1ULL << 8)
#define LL_MAKE_SOCK    (1ULL << 9)
#define LL_MAKE_FIFO    (1ULL << 10)
#define LL_MAKE_BLOCK   (1ULL << 11)
#define LL_MAKE_SYM     (1ULL << 12)
#define LL_ALL_FS       0x1fffULL

struct ll_attr {
    uint64_t handled_fs;
    uint64_t handled_net;
};

// landlock_path_beneath_attr is PACKED: u64 + s32 = 12 bytes.
struct __attribute__((packed)) ll_beneath {
    uint64_t allowed_access;
    int32_t  parent_fd;
};

static long ll_create(uint64_t fs, uint64_t net, uint64_t size, uint64_t flags) {
    struct ll_attr a = { fs, net };
    return syscall(SYS_landlock_create_ruleset, &a, size, flags);
}
static long ll_add(long rs, uint64_t type, const void *attr, uint64_t flags) {
    return syscall(SYS_landlock_add_rule, rs, type, attr, flags);
}
static long ll_restrict(long rs, uint64_t flags) {
    return syscall(SYS_landlock_restrict_self, rs, flags);
}
static int llerr(long r, int e) { return r == -1 && errno == e; }
#define cchk(cond, tag) do { if (!(cond)) { \
    printf("lltest child FAIL %s (errno=%d)\n", tag, errno); cf++; } \
} while (0)

int main(void) {
    // --- create_ruleset validation ladder (non-mutating) ---
    check(ll_create(LL_ALL_FS, 0, 8, 1) == 1,
          "create_ruleset VERSION flag returns ABI 1");
    check(ll_create(LL_ALL_FS, 0, 8, 2) == 0,
          "create_ruleset ERRATA flag returns 0");
    check(llerr(ll_create(LL_ALL_FS, 0, 8, 99), EINVAL),
          "create_ruleset bad flags EINVAL");
    check(llerr(ll_create(LL_ALL_FS, 0, 4, 0), EINVAL),
          "create_ruleset undersized attr EINVAL");
    check(llerr(ll_create(LL_ALL_FS, 0, 24, 0), EINVAL),
          "create_ruleset oversized attr EINVAL");
    check(llerr(ll_create(LL_ALL_FS | (1ULL << 13), 0, 8, 0), EINVAL),
          "create_ruleset unknown fs right EINVAL");
    check(llerr(ll_create(LL_ALL_FS, 1, 16, 0), EINVAL),
          "create_ruleset net rights (unenforced) EINVAL");
    long rs = ll_create(LL_ALL_FS, 0, 16, 0); // v2-sized attr, net=0
    check(rs >= 0, "create_ruleset v2-size attr ok");
    long rs8 = ll_create(LL_READ_FILE | LL_WRITE_FILE, 0, 8, 0);
    check(rs8 >= 0, "create_ruleset v1-size attr ok");
    check(llerr(ll_create(0, 0, 8, 0), ENOMSG),
          "create_ruleset empty handled ENOMSG");

    // --- add_rule validation ladder ---
    struct ll_beneath bad = { LL_ALL_FS, -1 };
    check(llerr(ll_add(rs, 2, &bad, 0), EINVAL), "add_rule NET_PORT type EINVAL");
    check(llerr(ll_add(rs, 1, &bad, 1), EINVAL), "add_rule nonzero flags EINVAL");
    struct ll_beneath zero = { 0, 0 };
    check(llerr(ll_add(rs, 1, &zero, 0), EINVAL), "add_rule empty allowed EINVAL");
    struct ll_beneath over = { 1ULL << 13, 0 };
    check(llerr(ll_add(rs, 1, &over, 0), EINVAL),
          "add_rule allowed outside handled EINVAL");
    check(llerr(ll_add(9999, 1, &bad, 0), EBADF), "add_rule bad rs fd EBADF");
    // A regular-file fd is not a usable scope root.
    int ff = open("motd.txt", O_RDONLY);
    check(ff >= 0, "open motd.txt for parent_fd probe");
    if (ff >= 0) {
        struct ll_beneath bp = { LL_READ_FILE, ff };
        check(llerr(ll_add(rs, 1, &bp, 0), EINVAL),
              "add_rule non-dir parent EINVAL");
        close(ff);
    }

    // --- fixtures: two sibling dirs + files, made BEFORE sandboxing ---
    mkdir("lltest_a", 0755);
    mkdir("lltest_b", 0755);
    int fa = open("lltest_a/in.txt", O_CREAT | O_RDWR, 0644);
    if (fa >= 0) { if (write(fa, "x", 1) != 1) fails++; close(fa); }
    int fb = open("lltest_b/in.txt", O_CREAT | O_RDWR, 0644);
    if (fb >= 0) { if (write(fb, "x", 1) != 1) fails++; close(fb); }
    int fr = open("lltest_root.txt", O_CREAT | O_RDWR, 0644);
    if (fr >= 0) { if (write(fr, "x", 1) != 1) fails++; close(fr); }
    // Same-dir rename pair + an O_RDWR handle on the denied file —
    // the child inherits frd to probe fd-mediated re-checks.
    int r1 = open("lltest_a/r1.txt", O_CREAT | O_WRONLY, 0644);
    if (r1 >= 0) { if (write(r1, "x", 1) != 1) fails++; close(r1); }
    int r2 = open("lltest_a/r2.txt", O_CREAT | O_WRONLY, 0644);
    if (r2 >= 0) { if (write(r2, "x", 1) != 1) fails++; close(r2); }
    int frd = open("lltest_root.txt", O_RDWR);
    // A file (not just a dir) is a valid PATH_BENEATH scope upstream.
    int fp = open("lltest_root.txt", O_PATH);
    check(fp >= 0, "O_PATH open file for scope probe");
    if (fp >= 0) {
        long rs3 = ll_create(LL_READ_FILE, 0, 8, 0);
        struct ll_beneath fr = { LL_READ_FILE, fp };
        check(rs3 >= 0 && ll_add(rs3, 1, &fr, 0) == 0,
              "add_rule file scope ok");
        if (rs3 >= 0) close(rs3);
        close(fp);
    }
    // Capture a name_to_handle_at handle on the denied file — the
    // sandboxed child re-opens it by handle (must EACCES).
    unsigned char hbuf[264];
    unsigned int hmid = 0;
    memset(hbuf, 0, sizeof hbuf);
    *(unsigned int *)hbuf = sizeof hbuf; // handle_bytes capacity
    syscall(303, (long)AT_FDCWD, "lltest_root.txt", hbuf, &hmid, 0);

    // Scope rs to lltest_a only.
    int pd = open("lltest_a", O_PATH | O_DIRECTORY);
    check(pd >= 0, "O_PATH open lltest_a for rule parent");
    if (pd >= 0) {
        struct ll_beneath rule = { LL_ALL_FS, pd };
        check(ll_add(rs, 1, &rule, 0) == 0, "add_rule PATH_BENEATH ok");
        // A second add on the same ruleset still works pre-restrict.
        struct ll_beneath rule2 = { LL_READ_DIR, pd };
        check(ll_add(rs, 1, &rule2, 0) == 0,
              "add_rule second rule ok");
        close(pd);
    }

    // restrict_self is PERMANENT — run it in a sacrificial child.
    pid_t pid = fork();
    if (pid == 0) {
        int cf = 0;
        // Bad flags / bad fd must fail even sandboxed.
        cchk(llerr(ll_restrict(rs, 1), EINVAL), "restrict bad flags");
        cchk(llerr(ll_restrict(9999, 0), EBADF), "restrict bad fd");
        cchk(ll_restrict(rs, 0) == 0, "restrict self");
        // The ruleset is frozen once it enforces — add_rule must
        // not widen live domains (upstream copies rules per-domain).
        struct ll_beneath post = { LL_READ_DIR, 0 };
        cchk(llerr(ll_add(rs, 1, &post, 0), EBUSY), "add_rule frozen EBUSY");
        // In scope: create+write+read under lltest_a.
        int f = open("lltest_a/new.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
        cchk(f >= 0 && write(f, "y", 1) == 1, "create+write in scope");
        if (f >= 0) close(f);
        f = open("lltest_a/in.txt", O_RDONLY);
        cchk(f >= 0, "read in-scope file");
        if (f >= 0) close(f);
        f = open("lltest_a", O_RDONLY | O_DIRECTORY);
        cchk(f >= 0, "read in-scope dir");
        if (f >= 0) close(f);
        // Out of scope: every handled right must deny.
        f = open("lltest_b", O_RDONLY | O_DIRECTORY);
        cchk(f < 0 && errno == EACCES, "dir open EACCES");
        if (f >= 0) close(f);
        f = open("lltest_root.txt", O_RDONLY);
        cchk(f < 0 && errno == EACCES, "file open EACCES");
        if (f >= 0) close(f);
        f = open("lltest_b/in.txt", O_RDWR);
        cchk(f < 0 && errno == EACCES, "rw open EACCES");
        if (f >= 0) close(f);
        cchk(mkdir("lltest_a/sub", 0755) == 0, "mkdir in scope");
        cchk(mkdir("lltest_b/sub", 0755) == -1 && errno == EACCES, "mkdir EACCES");
        cchk(unlink("lltest_a/in.txt") == 0, "unlink in scope");
        cchk(unlink("lltest_b/in.txt") == -1 && errno == EACCES, "unlink EACCES");
        // Reparenting is always forbidden in a v1 domain —
        // EXDEV like hook_path_link/hook_path_rename.
        cchk(rename("lltest_a/r1.txt", "lltest_a/r2.txt") == 0, "rename same-dir ok");
        cchk(rename("lltest_a/r2.txt", "lltest_b/r3.txt") == -1
            && errno == EXDEV, "rename reparent EXDEV");
        // Same-parent link is fine; cross-parent is EXDEV.
        int lk = link("lltest_a/new.txt", "lltest_a/l1.txt");
        cchk(lk == 0, "link same-dir ok");
        if (lk == 0) unlink("lltest_a/l1.txt");
        cchk(link("lltest_root.txt", "lltest_a/l2.txt") == -1
            && errno == EXDEV, "link reparent EXDEV");
        // fd-mediated re-checks: an fd opened BEFORE the sandbox
        // must not smuggle the denied file back in — via
        // /proc/self/fd, ftruncate, or mmap.
        char pp[64];
        snprintf(pp, sizeof pp, "proc/%d/fd/%d",
                 (int)syscall(SYS_getpid), frd);
        int pf = open(pp, O_RDONLY);
        cchk(pf < 0 && errno == EACCES, "proc-fd share EACCES");
        if (pf >= 0) close(pf);
        cchk(ftruncate(frd, 1) == -1 && errno == EACCES, "ftruncate EACCES");
        void *mm = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, frd, 0);
        cchk(mm == MAP_FAILED && errno == EACCES, "mmap file EACCES");
        // access(2) walks inode_permission — it must not probe
        // denied paths for free. F_OK stays existence-only.
        cchk(access("lltest_root.txt", R_OK) == -1
            && errno == EACCES, "access denied EACCES");
        cchk(access("lltest_a/new.txt", R_OK) == 0, "access in-scope ok");
        cchk(access("lltest_root.txt", F_OK) == 0, "access F_OK ok");
        // fallocate grows i_size like ftruncate — same WRITE_FILE gate.
        cchk(syscall(SYS_fallocate, frd, 0, 0, 4096) == -1
            && errno == EACCES, "fallocate EACCES");
        int af = open("lltest_a/new.txt", O_RDWR);
        cchk(af >= 0
            && syscall(SYS_fallocate, af, 0, 0, 8192) == 0,
            "fallocate in-scope ok");
        if (af >= 0) close(af);
        // pidfd_getfd pulls an OFD out of the unrestricted parent —
        // the caller's domain must re-check the resolved path.
        long pfd = syscall(434, (long)syscall(SYS_getppid), 0);
        cchk(pfd >= 0, "pidfd_open parent ok");
        if (pfd >= 0) {
            cchk(syscall(438, pfd, (long)frd, 0) == -1
                && errno == EACCES, "pidfd_getfd EACCES");
            close(pfd);
        }
        // open_by_handle_at re-mints an fd from a captured handle —
        // uid 0 passes its gate, so only Landlock can stop it.
        int mfd = open("lltest_a", O_RDONLY | O_DIRECTORY);
        cchk(mfd >= 0, "open dir for handle mountfd");
        if (mfd >= 0) {
            cchk(syscall(304, (long)mfd, hbuf, O_RDONLY) == -1
                && errno == EACCES, "open_by_handle EACCES");
            close(mfd);
        }
        // Shebang: the script is in scope but its interpreter is
        // not — EXECUTE must gate each resolved interpreter.
        int sf = open("lltest_a/s.sh", O_CREAT | O_WRONLY | O_TRUNC,
                      0755);
        if (sf >= 0) {
            cchk(write(sf, "#!lltest\n", 9) == 9, "write shebang script");
            close(sf);
        }
        chmod("lltest_a/s.sh", 0755);
        char *sargv[] = { "s.sh", NULL };
        char *senvp[] = { NULL };
        syscall(SYS_execve, "lltest_a/s.sh", sargv, senvp);
        // Reached only when execve failed — it must be EACCES.
        cchk(errno == EACCES, "shebang interp EACCES");
        _exit(100 + cf);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 100,
          "sandboxed child: scoped ops pass, EACCES outside");

    // Parent is unrestricted — lltest_b still opens fine.
    int pf = open("lltest_b/in.txt", O_RDWR);
    check(pf >= 0, "parent unrestricted after child restrict_self");
    if (pf >= 0) close(pf);

    close(rs);
    close(rs8);
    close(frd);
    // Leave the fs as found — live vfiles/vdirs pin kernel memory
    // past the frame-accounting window.
    unlink("lltest_a/in.txt");
    unlink("lltest_a/l1.txt");
    unlink("lltest_a/new.txt");
    unlink("lltest_a/r2.txt");
    unlink("lltest_a/s.sh");
    rmdir("lltest_a/sub");
    rmdir("lltest_a");
    unlink("lltest_b/in.txt");
    rmdir("lltest_b");
    unlink("lltest_root.txt");
    printf("lltest: %s\n", fails ? "FAILURES" : "all ok");
    return fails;
}
