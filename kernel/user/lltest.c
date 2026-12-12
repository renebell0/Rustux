// lltest — Landlock ABI proof: create_ruleset/add_rule/
// restrict_self validation ladder + PATH_BENEATH enforcement +
// REFER cross-directory link/rename semantics + NET_PORT TCP
// bind/connect rules + IOCTL_DEV device-ioctl gating. The
// sandboxed children restrict themselves
// and prove in-scope ops pass while out-of-scope ops answer
// EACCES/EXDEV; the parent stays unrestricted throughout.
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
#include <sys/ptrace.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <sys/time.h>
#include <grp.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sched.h>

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

#ifndef SYS_settimeofday
#define SYS_settimeofday 164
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
#define LL_REFER        (1ULL << 13) // ABI v2
#define LL_TRUNCATE     (1ULL << 14) // ABI v3
#define LL_IOCTL_DEV    (1ULL << 15) // ABI v5
#define LL_RESOLVE_UNIX (1ULL << 16) // ABI v9
#define LL_ALL_FS       0x1fffULL

// ABI v4 net rights (handled_access_net).
#define LL_NET_BIND_TCP     0x1
#define LL_NET_CONNECT_TCP  0x2
#define LL_NET_BIND_UDP     0x4      // ABI v10
#define LL_NET_CONNECT_SEND_UDP 0x8  // ABI v10

// ABI v6 scope flags (ruleset_attr.scoped).
#define LL_SCOPE_ABSTRACT_UNIX_SOCKET  0x1
#define LL_SCOPE_SIGNAL                0x2

struct ll_attr {
    uint64_t handled_fs;
    uint64_t handled_net;
};

// ABI v6 attr gains the scoped u64 — size 24.
struct ll_attr3 {
    uint64_t handled_fs;
    uint64_t handled_net;
    uint64_t scoped;
};

// ABI v10 attr gains the three quiet u64s — size 48.
struct ll_attr6 {
    uint64_t handled_fs;
    uint64_t handled_net;
    uint64_t scoped;
    uint64_t quiet_fs;
    uint64_t quiet_net;
    uint64_t quiet_scoped;
};

// landlock_path_beneath_attr is PACKED: u64 + s32 = 12 bytes.
struct __attribute__((packed)) ll_beneath {
    uint64_t allowed_access;
    int32_t  parent_fd;
};

// landlock_net_port_attr: u64 allowed_access + u64 port (host order).
struct ll_netport {
    uint64_t allowed_access;
    uint64_t port;
};

// landlock_namespace_attr (ABI v12): permissions + two CLONE_NEW*
// bitmasks.
struct ll_nsrule {
    uint64_t permissions;
    uint64_t allowed_types;
    uint64_t quiet_types;
};
#define LL_PERM_NAMESPACE_USE 1
#define LL_PERM_CAPABILITY_USE 2

// Linux capability numbers (capabilities(7)); CAP_LAST_CAP is 40.
#define CAP_KILL        5
#define CAP_SETGID      6
#define CAP_SETUID      7
#define CAP_SYS_CHROOT  18
#define CAP_SYS_PTRACE  19
#define CAP_SYS_PACCT   20
#define CAP_SYS_ADMIN   21
#define CAP_SYS_BOOT    22
#define CAP_SYS_NICE    23
#define CAP_SYS_TIME    25
#define CAP_SYSLOG      34

// landlock_capability_attr (ABI v13): permissions + two CAP_*
// bitmasks (1ULL << CAP_*).
struct ll_caprule {
    uint64_t permissions;
    uint64_t allowed_caps;
    uint64_t quiet_caps;
};

static long ll_create(uint64_t fs, uint64_t net, uint64_t size, uint64_t flags) {
    struct ll_attr a = { fs, net };
    return syscall(SYS_landlock_create_ruleset, &a, size, flags);
}
static long ll_create6(uint64_t fs, uint64_t net, uint64_t scoped) {
    struct ll_attr3 a = { fs, net, scoped };
    return syscall(SYS_landlock_create_ruleset, &a, 24, 0);
}
static long ll_create48(uint64_t fs, uint64_t net, uint64_t scoped,
                        uint64_t qfs, uint64_t qnet, uint64_t qsc) {
    struct ll_attr6 a = { fs, net, scoped, qfs, qnet, qsc };
    return syscall(SYS_landlock_create_ruleset, &a, 48, 0);
}
// ABI v12 attr gains handled_permissions — size 56.
struct ll_attr7 {
    uint64_t handled_fs;
    uint64_t handled_net;
    uint64_t scoped;
    uint64_t quiet_fs;
    uint64_t quiet_net;
    uint64_t quiet_scoped;
    uint64_t handled_perms;
};
static long ll_create56(uint64_t fs, uint64_t net, uint64_t scoped,
                        uint64_t qfs, uint64_t qnet, uint64_t qsc,
                        uint64_t perms) {
    struct ll_attr7 a = { fs, net, scoped, qfs, qnet, qsc, perms };
    return syscall(SYS_landlock_create_ruleset, &a, 56, 0);
}
static long ll_create_raw(const void *buf, uint64_t size) {
    return syscall(SYS_landlock_create_ruleset, buf, size, 0);
}
// Bind an AF_UNIX socket to an abstract (\0-prefixed) name.
static int ll_ubind(int fd, const char *name, int namelen) {
    struct sockaddr_un u;
    memset(&u, 0, sizeof u);
    u.sun_family = AF_UNIX;
    u.sun_path[0] = 0;
    memcpy(&u.sun_path[1], name, namelen);
    return bind(fd, (struct sockaddr *)&u,
                (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + namelen));
}
static int ll_ubind_path(int fd, const char *path) {
    struct sockaddr_un u;
    memset(&u, 0, sizeof u);
    u.sun_family = AF_UNIX;
    strncpy(u.sun_path, path, sizeof u.sun_path - 1);
    return bind(fd, (struct sockaddr *)&u,
                (socklen_t)(offsetof(struct sockaddr_un, sun_path)
                            + strlen(path) + 1));
}
static long ll_add(long rs, uint64_t type, const void *attr, uint64_t flags) {
    return syscall(SYS_landlock_add_rule, rs, type, attr, flags);
}
static long ll_restrict(long rs, uint64_t flags) {
    return syscall(SYS_landlock_restrict_self, rs, flags);
}
static long ll_rule(long rs, const char *path, uint64_t access, int flags) {
    int d = open(path, O_PATH | flags);
    if (d < 0) return -100;
    struct ll_beneath r = { access, d };
    long rc = ll_add(rs, 1, &r, 0);
    close(d);
    return rc;
}
static int llerr(long r, int e) { return r == -1 && errno == e; }
static void tinyfile(const char *path) {
    int f = open(path, O_CREAT | O_WRONLY, 0644);
    if (f >= 0) {
        if (write(f, "x", 1) != 1) fails++;
        close(f);
    }
}
#define cchk(cond, tag) do { if (!(cond)) { \
    printf("lltest child FAIL %s (errno=%d)\n", tag, errno); cf++; } \
} while (0)

// SIGUSR1 handlers for the ABI v6 SIGIO/fown probes — the scoped
// child counts its own deliveries; the parent counts the one the
// scope gate must drop.
static volatile int got_usr1_self;
static volatile int got_usr1_parent;
static void usr1_self(int s) { (void)s; got_usr1_self++; }
static void usr1_parent(int s) { (void)s; got_usr1_parent++; }

// ABI v8 TSYNC probe thread: two-phase open() of a path the
// caller's ruleset will deny — phase 1 must succeed (pre-domain),
// phase 2 must answer EACCES once TSYNC converges the group.
static volatile int ts_phase;
static volatile long ts_e1, ts_e2;
static volatile long ts_n1, ts_n2;
static char ts_stk[65536] __attribute__((aligned(16)));
static int ts_thr(void *a) {
    (void)a;
    while (ts_phase == 0) usleep(200);
    int f = open("lltest_root.txt", O_RDONLY);
    ts_e1 = f < 0 ? -errno : 0;
    if (f >= 0) close(f);
    ts_n1 = syscall(SYS_prctl, 39, 0, 0, 0, 0);
    while (ts_phase == 1) usleep(200);
    f = open("lltest_root.txt", O_RDONLY);
    ts_e2 = f < 0 ? -errno : 0;
    if (f >= 0) close(f);
    ts_n2 = syscall(SYS_prctl, 39, 0, 0, 0, 0);
    return 0;
}

int main(void) {
    // --- create_ruleset validation ladder (non-mutating) ---
    // VERSION/ERRATA require attr==NULL && size==0 upstream.
    check(syscall(SYS_landlock_create_ruleset, 0, 0, 1) == 13,
          "create_ruleset VERSION flag returns ABI 13");
    check(syscall(SYS_landlock_create_ruleset, 0, 0, 2) == 0,
          "create_ruleset ERRATA flag returns 0");
    check(llerr(ll_create(LL_ALL_FS, 0, 8, 1), EINVAL),
          "create_ruleset VERSION with attr EINVAL");
    check(llerr(ll_create(LL_ALL_FS, 0, 8, 99), EINVAL),
          "create_ruleset bad flags EINVAL");
    check(llerr(ll_create(LL_ALL_FS, 0, 4, 0), EINVAL),
          "create_ruleset undersized attr EINVAL");
    // ABI v6: size 24 is the scoped-attr size.
    {
        long t6 = ll_create6(LL_ALL_FS, 0, 0);
        check(t6 >= 0, "create_ruleset v6-size attr ok");
        if (t6 >= 0) close(t6);
    }
    // ABI v10/v11: attr sizes 8..=48 zero-fill (32/40 are the
    // quiet-field sizes); past 48 the tail must be all-zero
    // (v12's handled_permissions is unknown to this ABI) and
    // >PAGE_SIZE is E2BIG. Quiet masks must be subsets.
    {
        uint64_t buf[8];
        memset(buf, 0, sizeof buf);
        buf[0] = LL_ALL_FS;
        long t32 = ll_create_raw(buf, 32);
        check(t32 >= 0, "create_ruleset v10-size attr ok");
        if (t32 >= 0) close(t32);
        long t56 = ll_create_raw(buf, 56);
        check(t56 >= 0, "create_ruleset zero-tail 56B attr ok");
        if (t56 >= 0) close(t56);
        buf[7] = 1; // nonzero byte inside the 56..64 tail
        check(llerr(ll_create_raw(buf, 64), E2BIG),
              "create_ruleset nonzero tail E2BIG");
        buf[7] = 0;
        // buf[6] is handled_permissions@48 at ABI v12 — a
        // permission-only ruleset is legal (no ENOMSG).
        buf[6] = 1; // NAMESPACE_USE
        long tp0 = ll_create_raw(buf, 56);
        check(tp0 >= 0, "create_ruleset perms-only attr ok");
        if (tp0 >= 0) close(tp0);
        buf[6] = 2; // CAPABILITY_USE — legal since ABI v13
        long tp2 = ll_create_raw(buf, 56);
        check(tp2 >= 0, "create_ruleset CAPABILITY_USE ok");
        if (tp2 >= 0) close(tp2);
        buf[6] = 4; // unknown permission bit → EINVAL
        check(llerr(ll_create_raw(buf, 56), EINVAL),
              "create_ruleset unknown permission EINVAL");
        buf[6] = 0;
        // A real zeroed page proves the >PAGE_SIZE cap fires
        // before any tail read (buf is only 64B on the stack).
        void *zpg = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(zpg != MAP_FAILED, "mmap zero page for size probes");
        if (zpg != MAP_FAILED) {
            ((uint64_t *)zpg)[0] = LL_ALL_FS;
            long t4096 = ll_create_raw(zpg, 4096);
            check(t4096 >= 0, "create_ruleset 4096B attr ok");
            if (t4096 >= 0) close(t4096);
            check(llerr(ll_create_raw(zpg, 4097), E2BIG),
                  "create_ruleset >PAGE_SIZE attr E2BIG");
            munmap(zpg, 8192);
        }
        check(llerr(ll_create_raw(buf, 7), EINVAL),
              "create_ruleset size<8 EINVAL");
        // Partial quiet-field parse: size 40 carries quiet_fs +
        // quiet_net, quiet_scoped zero-fills.
        {
            uint64_t pbuf[5];
            memset(pbuf, 0, sizeof pbuf);
            pbuf[0] = LL_ALL_FS;
            pbuf[3] = LL_READ_FILE; // quiet_fs
            pbuf[4] = 1;            // quiet_net bit0 ⊆ handled? no —
            // handled_net is 0 here → must EINVAL, proving the
            // field at offset 32 was really parsed.
            check(llerr(ll_create_raw(pbuf, 40), EINVAL),
                  "create_ruleset partial quiet_net EINVAL");
            pbuf[4] = 0;
            long tp = ll_create_raw(pbuf, 40);
            check(tp >= 0, "create_ruleset partial quiet attr ok");
            if (tp >= 0) close(tp);
        }
    }
    // quiet_access_fs must be a subset of handled_access_fs —
    // here quiet claims WRITE_FILE the ruleset doesn't handle.
    check(llerr(ll_create48(LL_READ_FILE, 0, 0,
                            LL_WRITE_FILE, 0, 0), EINVAL),
          "create_ruleset quiet_fs superset EINVAL");
    check(llerr(ll_create48(0, 0, LL_SCOPE_SIGNAL,
                            0, 0, LL_SCOPE_ABSTRACT_UNIX_SOCKET),
                EINVAL),
          "create_ruleset quiet_scoped superset EINVAL");
    check(llerr(ll_create48(0, LL_NET_BIND_TCP, 0,
                            0, LL_NET_CONNECT_TCP, 0), EINVAL),
          "create_ruleset quiet_net superset EINVAL");
    {
        long tq = ll_create48(LL_ALL_FS, 0, 0,
                              LL_READ_FILE, 0, 0);
        check(tq >= 0, "create_ruleset quiet-subset attr ok");
        if (tq >= 0) close(tq);
    }
    // Unknown scope bits EINVAL; a scope-only ruleset is legal
    // (handled_fs==handled_net==0 but scoped!=0 → no ENOMSG).
    check(llerr(ll_create6(0, 0, 4), EINVAL),
          "create_ruleset unknown scope EINVAL");
    check(llerr(ll_create6(0, 0, 0), ENOMSG),
          "create_ruleset empty v6 attr ENOMSG");
    // ABI v9: RESOLVE_UNIX (bit 16) is now known; bit 17 is the
    // unknown-right probe.
    check(llerr(ll_create(LL_ALL_FS | (1ULL << 17), 0, 8, 0), EINVAL),
          "create_ruleset unknown fs right EINVAL");
    long rsx = ll_create(LL_RESOLVE_UNIX, 0, 16, 0);
    check(rsx >= 0, "create_ruleset RESOLVE_UNIX-only ok");
    if (rsx >= 0) close(rsx);
    long rsr = ll_create(LL_ALL_FS | LL_REFER, 0, 16, 0);
    check(rsr >= 0, "create_ruleset REFER right accepted");
    if (rsr >= 0) close(rsr);
    // ABI v10: the UDP net bits are now known too; bit 4 (ABI v12
    // permission-class territory) is the unknown-net probe, and a
    // net-only ruleset is legal.
    check(llerr(ll_create(LL_ALL_FS, 0x10, 16, 0), EINVAL),
          "create_ruleset unknown net right EINVAL");
    long rsu0 = ll_create(0, LL_NET_BIND_UDP | LL_NET_CONNECT_SEND_UDP,
                          16, 0);
    check(rsu0 >= 0, "create_ruleset UDP-only net ruleset ok");
    if (rsu0 >= 0) close(rsu0);
    long rsn0 = ll_create(0, LL_NET_BIND_TCP | LL_NET_CONNECT_TCP,
                          16, 0);
    check(rsn0 >= 0, "create_ruleset net-only ruleset ok");
    if (rsn0 >= 0) close(rsn0);
    check(llerr(ll_create(0, 0, 16, 0), ENOMSG),
          "create_ruleset empty fs+net ENOMSG");
    long rs = ll_create(LL_ALL_FS, 0, 16, 0); // v2-sized attr, net=0
    check(rs >= 0, "create_ruleset v2-size attr ok");
    long rs8 = ll_create(LL_READ_FILE | LL_WRITE_FILE, 0, 8, 0);
    check(rs8 >= 0, "create_ruleset v1-size attr ok");
    check(llerr(ll_create(0, 0, 8, 0), ENOMSG),
          "create_ruleset empty handled ENOMSG");

    // --- add_rule validation ladder ---
    struct ll_beneath bad = { LL_ALL_FS, -1 };
    check(llerr(ll_add(rs, 3, &bad, 0), EINVAL),
          "add_rule NAMESPACE type EINVAL");
    check(llerr(ll_add(rs, 1, &bad, 2), EINVAL),
          "add_rule unknown flag bit EINVAL");
    struct ll_beneath zero = { 0, 0 };
    check(llerr(ll_add(rs, 1, &zero, 0), ENOMSG),
          "add_rule empty allowed ENOMSG");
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

    // --- ABI v10 QUIET flag: bit 0 is the only legal flag; QUIET
    // on a ruleset lacking the matching quiet mask is EINVAL, and
    // a quiet-only rule (allowed==0) is legal where plain empty
    // is ENOMSG. No audit infra exists — the masks only gate
    // whether the flag is accepted.
    long rs_q = ll_create48(LL_ALL_FS,
                            LL_NET_BIND_TCP | LL_NET_CONNECT_TCP,
                            0, LL_READ_FILE, LL_NET_BIND_TCP, 0);
    check(rs_q >= 0, "create_ruleset quiet masks ok");
    long rs_q2 = ll_create48(0, LL_NET_BIND_TCP, 0, 0, 0, 0);
    check(rs_q2 >= 0, "create_ruleset net-no-quiet ok");
    // Field-selection discriminators: rs_qA has quiet_net but no
    // quiet_fs; rs_qB the reverse. A kernel checking the wrong
    // quiet field for a rule type fails these.
    long rs_qA = ll_create48(LL_ALL_FS, LL_NET_BIND_TCP, 0,
                             0, LL_NET_BIND_TCP, 0);
    long rs_qB = ll_create48(LL_ALL_FS, LL_NET_BIND_TCP, 0,
                             LL_READ_FILE, 0, 0);
    check(rs_qA >= 0 && rs_qB >= 0, "create_ruleset quiet split ok");
    if (rs_q >= 0 && rs_q2 >= 0 && rs_qA >= 0 && rs_qB >= 0) {
        int dq = open(".", O_RDONLY | O_DIRECTORY);
        check(dq >= 0, "open . for quiet rule probes");
        struct ll_beneath qr = { LL_READ_FILE, dq };
        struct ll_beneath qw = { LL_WRITE_FILE, dq };
        struct ll_beneath qz = { 0, dq };
        struct ll_netport qn = { LL_NET_BIND_TCP, 4444 };
        struct ll_netport qnz = { 0, 4445 };
        struct ll_netport nq = { LL_NET_BIND_TCP, 4446 };
        check(llerr(ll_add(rs, 1, &qr, 1), EINVAL),
              "add_rule QUIET without quiet_fs EINVAL");
        check(llerr(ll_add(rs_q2, 2, &nq, 1), EINVAL),
              "add_rule QUIET without quiet_net EINVAL");
        check(llerr(ll_add(rs_qA, 1, &qr, 1), EINVAL),
              "add_rule QUIET fs needs quiet_fs EINVAL");
        check(llerr(ll_add(rs_qB, 2, &qn, 1), EINVAL),
              "add_rule QUIET net needs quiet_net EINVAL");
        check(ll_add(rs_q, 1, &qr, 1) == 0,
              "add_rule QUIET path rule ok");
        // QUIET only needs the mask nonzero — allowed bits may
        // exceed the quiet mask (upstream checks quiet_access
        // for suppression scope, not as an allowed subset).
        check(ll_add(rs_q, 1, &qw, 1) == 0,
              "add_rule QUIET non-quiet right ok");
        check(ll_add(rs_q, 1, &qz, 1) == 0,
              "add_rule quiet-only fs rule ok");
        check(ll_add(rs_q, 2, &qn, 1) == 0,
              "add_rule QUIET net rule ok");
        check(ll_add(rs_q, 2, &qnz, 1) == 0,
              "add_rule quiet-only net rule ok");
        check(ll_add(rs_qA, 2, &qn, 1) == 0,
              "add_rule QUIET net on quiet_net-only ok");
        check(ll_add(rs_qB, 1, &qr, 1) == 0,
              "add_rule QUIET fs on quiet_fs-only ok");
        if (dq >= 0) close(dq);
        close(rs_q);
        close(rs_q2);
        close(rs_qA);
        close(rs_qB);
    }

    // --- ABI v12 NAMESPACE rule probes: type 3 needs a ruleset
    // handling NAMESPACE_USE; permissions must be exactly 1;
    // flags are rejected outright; unknown CLONE bits mask off.
    long rs_ns = ll_create56(0, 0, 0, 0, 0, 0, LL_PERM_NAMESPACE_USE);
    check(rs_ns >= 0, "create_ruleset perms-only v12 ok");
    long rs_nsf = ll_create56(LL_ALL_FS, 0, 0, 0, 0, 0, 0);
    check(rs_nsf >= 0, "create_ruleset fs-no-perms ok");
    if (rs_ns >= 0 && rs_nsf >= 0) {
        struct ll_nsrule nr = { LL_PERM_NAMESPACE_USE,
                                CLONE_NEWUTS | CLONE_NEWIPC, 0 };
        struct ll_nsrule nz = { LL_PERM_NAMESPACE_USE, 0, 0 };
        struct ll_nsrule nq_ = { 0, CLONE_NEWUTS, 0 };
        struct ll_nsrule nb = { 2, CLONE_NEWUTS, 0 };
        struct ll_nsrule nquiet = { LL_PERM_NAMESPACE_USE, 0,
                                    CLONE_NEWPID };
        check(llerr(ll_add(rs_nsf, 3, &nr, 0), EINVAL),
              "ns rule without handled perm EINVAL");
        check(llerr(ll_add(rs_ns, 3, &nr, 1), EINVAL),
              "ns rule QUIET flag EINVAL");
        check(llerr(ll_add(rs_ns, 3, &nz, 0), ENOMSG),
              "ns rule empty types ENOMSG");
        check(llerr(ll_add(rs_ns, 3, &nq_, 0), ENOMSG),
              "ns rule zero perms ENOMSG");
        check(llerr(ll_add(rs_ns, 3, &nb, 0), EINVAL),
              "ns rule wrong perms EINVAL");
        check(llerr(ll_add(rs_ns, 5, &nr, 0), EINVAL),
              "rule type 5 EINVAL");
        check(ll_add(rs_ns, 3, &nr, 0) == 0,
              "ns rule allow UTS+IPC ok");
        check(ll_add(rs_ns, 3, &nquiet, 0) == 0,
              "ns rule quiet-only ok");
        // rs_ns stays open — the enforcement child restricts it.
        close(rs_nsf);
    }

    // --- fixtures: two sibling dirs + files, made BEFORE sandboxing ---
    mkdir("lltest_a", 0755);
    mkdir("lltest_b", 0755);
    int fa = open("lltest_a/in.txt", O_CREAT | O_RDWR, 0644);
    if (fa >= 0) { if (write(fa, "x", 1) != 1) fails++; close(fa); }
    int fb = open("lltest_b/in.txt", O_CREAT | O_RDWR, 0644);
    if (fb >= 0) { if (write(fb, "x", 1) != 1) fails++; close(fb); }
    // Rename-over-existing target under lltest_b — rs2's lltest_b
    // rule grants MAKE_REG but not REMOVE_FILE, so overwriting it
    // must EACCES (maybe_remove) before REFER is even consulted.
    int fe = open("lltest_b/exist.txt", O_CREAT | O_WRONLY, 0644);
    if (fe >= 0) { if (write(fe, "x", 1) != 1) fails++; close(fe); }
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
        long rs3 = ll_create(LL_READ_FILE | LL_MAKE_REG | LL_TRUNCATE,
                             0, 8, 0);
        struct ll_beneath fr = { LL_READ_FILE, fp };
        check(rs3 >= 0 && ll_add(rs3, 1, &fr, 0) == 0,
              "add_rule file scope ok");
        // Directory-content rights can't tie to a file scope.
        struct ll_beneath fd_ = { LL_MAKE_REG, fp };
        check(llerr(ll_add(rs3, 1, &fd_, 0), EINVAL),
              "add_rule file scope dir-right EINVAL");
        // TRUNCATE is file-applicable (upstream ACCESS_FILE) —
        // legal on a file scope.
        struct ll_beneath ft = { LL_TRUNCATE, fp };
        check(ll_add(rs3, 1, &ft, 0) == 0,
              "add_rule file scope TRUNCATE ok");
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

    // --- ABI v2 REFER fixtures: a second ruleset whose rules grant
    // asymmetric rights so the "no gaining rights" EXDEV is
    // observable. rs2 handles {READ,WRITE,REMOVE_FILE,MAKE_REG,
    // REFER}; lltest_a grants everything but WRITE_FILE, the
    // lltest_a/gsub subtree adds WRITE_FILE, and lltest_b gets
    // MAKE_REG only (no REFER — a pure REFER-denial probe).
    mkdir("lltest_a/gsub", 0755);
    mkdir("lltest_a/gsub2", 0755);
    int g5 = open("lltest_a/g5.txt", O_CREAT | O_WRONLY, 0644);
    if (g5 >= 0) { if (write(g5, "x", 1) != 1) fails++; close(g5); }
    // A symlink whose cross-parent rename must require MAKE_SYM,
    // not the MAKE_REG bit lltest_a does grant.
    if (symlink("x", "lltest_a/gsub2/sym") != 0) fails++;
    long rs2 = ll_create(LL_READ_FILE | LL_WRITE_FILE
                         | LL_REMOVE_FILE | LL_MAKE_REG | LL_MAKE_SYM
                         | LL_REFER,
                         0, 16, 0);
    check(rs2 >= 0, "create_ruleset v2 REFER ruleset ok");
    if (rs2 >= 0) {
        int d;
        d = open("lltest_a", O_PATH | O_DIRECTORY);
        struct ll_beneath ra = { LL_READ_FILE | LL_REMOVE_FILE
                                | LL_MAKE_REG | LL_REFER, d };
        check(d >= 0 && ll_add(rs2, 1, &ra, 0) == 0,
              "rs2 rule lltest_a ok");
        if (d >= 0) close(d);
        d = open("lltest_a/gsub", O_PATH | O_DIRECTORY);
        struct ll_beneath rb = { LL_READ_FILE | LL_WRITE_FILE
                                | LL_REMOVE_FILE | LL_MAKE_REG
                                | LL_REFER, d };
        check(d >= 0 && ll_add(rs2, 1, &rb, 0) == 0,
              "rs2 rule lltest_a/gsub ok");
        if (d >= 0) close(d);
        d = open("lltest_b", O_PATH | O_DIRECTORY);
        struct ll_beneath rc = { LL_MAKE_REG, d };
        check(d >= 0 && ll_add(rs2, 1, &rc, 0) == 0,
              "rs2 rule lltest_b (no REFER) ok");
        if (d >= 0) close(d);
    }

    // --- Object-type regression fixtures: dst differs from src only
    // by READ_DIR, a directory-content right. Moving a regular file
    // must ignore that difference; moving a directory must not.
    uint64_t type_base = LL_READ_FILE | LL_WRITE_FILE
                         | LL_REMOVE_FILE | LL_MAKE_REG
                         | LL_REMOVE_DIR | LL_MAKE_DIR | LL_REFER;
    mkdir("lltest_ty_src", 0755);
    mkdir("lltest_ty_dst", 0755);
    mkdir("lltest_ty_src/dir", 0755);
    tinyfile("lltest_ty_src/f");
    long rs_type = ll_create(type_base | LL_READ_DIR, 0, 16, 0);
    check(rs_type >= 0, "create object-type ruleset ok");
    if (rs_type >= 0) {
        check(ll_rule(rs_type, "lltest_ty_src", type_base,
                      O_DIRECTORY) == 0, "type rule src ok");
        check(ll_rule(rs_type, "lltest_ty_dst",
                      type_base | LL_READ_DIR, O_DIRECTORY) == 0,
              "type rule dst ok");
    }

    // --- Dormant nested-rule regression fixtures. The nested scope
    // is real when the rule is added, then removed; the path-string
    // rule remains and must still make the directory reparent EXDEV.
    mkdir("lltest_nsrc", 0755);
    mkdir("lltest_nsrc/tree", 0755);
    tinyfile("lltest_nsrc/tree/inner");
    mkdir("lltest_ndst", 0755);
    mkdir("lltest_ndst/tree", 0755);
    tinyfile("lltest_ndst/tree/inner");
    uint64_t nest_base = LL_WRITE_FILE | LL_REMOVE_DIR
                         | LL_MAKE_DIR | LL_REFER;
    long rs_nest = ll_create(nest_base, 0, 16, 0);
    check(rs_nest >= 0, "create nested-rule ruleset ok");
    if (rs_nest >= 0) {
        check(ll_rule(rs_nest, "lltest_nsrc",
                      LL_REMOVE_DIR | LL_MAKE_DIR | LL_REFER,
                      O_DIRECTORY) == 0, "nested rule src ok");
        check(ll_rule(rs_nest, "lltest_ndst",
                      LL_REMOVE_DIR | LL_MAKE_DIR | LL_REFER,
                      O_DIRECTORY) == 0, "nested rule dst ok");
        check(ll_rule(rs_nest, "lltest_ndst/tree/inner",
                      LL_WRITE_FILE, 0) == 0,
              "nested dormant file rule ok");
    }
    unlink("lltest_ndst/tree/inner");
    rmdir("lltest_ndst/tree");

    // --- Archive-overwrite regression fixtures: root grants enough
    // MAKE_REG+REFER that the rename would succeed without the
    // target victim's missing REMOVE_FILE. motd.txt is initrd-backed.
    mkdir("lltest_arcsrc", 0755);
    tinyfile("lltest_arcsrc/f");
    long rs_arc = ll_create(LL_MAKE_REG | LL_REMOVE_FILE | LL_REFER,
                            0, 16, 0);
    check(rs_arc >= 0, "create archive-overwrite ruleset ok");
    if (rs_arc >= 0) {
        check(ll_rule(rs_arc, "/", LL_MAKE_REG | LL_REFER,
                      O_DIRECTORY) == 0, "archive root rule ok");
        check(ll_rule(rs_arc, "lltest_arcsrc",
                      LL_MAKE_REG | LL_REMOVE_FILE | LL_REFER,
                      O_DIRECTORY) == 0, "archive src rule ok");
    }

    // --- ABI v3 TRUNCATE fixtures: rs3 handles {READ,WRITE,
    // TRUNCATE,MAKE_REG}; lltest_a grants read+write+make but no
    // TRUNCATE, the lltest_a/tsub subtree adds TRUNCATE. An OFD
    // opened before restrict keeps
    // its frozen mask — the child proves that too.
    mkdir("lltest_a/tsub", 0755);
    tinyfile("lltest_a/t1.txt");
    tinyfile("lltest_a/tsub/t2.txt");
    long rs3 = ll_create(LL_READ_FILE | LL_WRITE_FILE | LL_TRUNCATE
                         | LL_MAKE_REG, 0, 16, 0);
    check(rs3 >= 0, "create_ruleset v3 TRUNCATE ruleset ok");
    if (rs3 >= 0) {
        // MAKE_REG rides along so O_TMPFILE/O_CREAT probes can
        // mint inodes; TRUNCATE stays ungranted on lltest_a.
        check(ll_rule(rs3, "lltest_a",
                      LL_READ_FILE | LL_WRITE_FILE | LL_MAKE_REG,
                      O_DIRECTORY) == 0, "rs3 rule lltest_a ok");
        check(ll_rule(rs3, "lltest_a/tsub",
                      LL_READ_FILE | LL_WRITE_FILE | LL_TRUNCATE
                      | LL_MAKE_REG,
                      O_DIRECTORY) == 0, "rs3 rule lltest_a/tsub ok");
    }

    // --- ABI v4 NET_PORT fixtures: rs_net handles TCP BIND+CONNECT.
    // Port 0 grants ephemeral bind; 48080 CONNECT only; 49090 BIND
    // only; 47070 gets two same-port rules that must merge. A
    // parent-side loopback listener on :48080 lets the child's
    // allowed connect complete the handshake without accept().
    long rs_net = ll_create(0, LL_NET_BIND_TCP | LL_NET_CONNECT_TCP,
                            16, 0);
    check(rs_net >= 0, "create_ruleset v4 net ruleset ok");
    if (rs_net >= 0) {
        struct ll_netport np0 = { LL_NET_BIND_TCP, 0 };
        check(ll_add(rs_net, 2, &np0, 0) == 0, "net rule port0 BIND ok");
        struct ll_netport np8 = { LL_NET_CONNECT_TCP, 48080 };
        check(ll_add(rs_net, 2, &np8, 0) == 0,
              "net rule 48080 CONNECT ok");
        struct ll_netport np9 = { LL_NET_BIND_TCP, 49090 };
        check(ll_add(rs_net, 2, &np9, 0) == 0, "net rule 49090 BIND ok");
        struct ll_netport nm1 = { LL_NET_CONNECT_TCP, 47070 };
        struct ll_netport nm2 = { LL_NET_BIND_TCP, 47070 };
        check(ll_add(rs_net, 2, &nm1, 0) == 0
              && ll_add(rs_net, 2, &nm2, 0) == 0,
              "net same-port rules merge ok");
        // Validation ladder — all must fail before restrict.
        struct ll_netport nbad = { 4, 1 }; // BIND_UDP ∉ handled
        check(llerr(ll_add(rs_net, 2, &nbad, 0), EINVAL),
              "net rule outside handled EINVAL");
        struct ll_netport nwide = { LL_NET_BIND_TCP, 70000 };
        check(llerr(ll_add(rs_net, 2, &nwide, 0), EINVAL),
              "net rule port>65535 EINVAL");
        struct ll_netport nzero = { 0, 1 };
        check(llerr(ll_add(rs_net, 2, &nzero, 0), ENOMSG),
              "net rule empty allowed ENOMSG");
        check(llerr(ll_add(rs_net, 2, &np0, 1), EINVAL),
              "net rule nonzero flags EINVAL");
    }
    int lsn = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in lla;
    memset(&lla, 0, sizeof lla);
    lla.sin_family = AF_INET;
    lla.sin_port = htons(48080);
    lla.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    check(lsn >= 0
          && bind(lsn, (struct sockaddr *)&lla, sizeof lla) == 0
          && listen(lsn, 4) == 0,
          "net listener :48080 ok");
    // A net-only layer handles no fs rights — cross-parent rename
    // must NOT hit the implicit REFER denial (regression probe for
    // the handled_fs==0 skip in ll_reparent).
    mkdir("lltest_netA", 0755);
    mkdir("lltest_netB", 0755);
    tinyfile("lltest_netA/nf");

    // restrict_self is PERMANENT — run it in a sacrificial child.
    pid_t pid = fork();
    if (pid == 0) {
        int cf = 0;
        // Bad flags / bad fd must fail even sandboxed.
        // ABI v7-v11 restrict_self flags: bits 0-4 are known
        // (LOG_*, TSYNC, NO_NEW_PRIVS) — bit 5+ stays EINVAL.
        cchk(llerr(ll_restrict(rs, 32), EINVAL), "restrict bad flags");
        cchk(llerr(ll_restrict(rs, ~0ULL), EINVAL), "restrict all-flags EINVAL");
        cchk(llerr(ll_restrict(9999, 0), EBADF), "restrict bad fd");
        // Flags-only call: rs_fd -1 with just LOG_SUBDOMAINS_OFF
        // (±TSYNC) is upstream's log-retune path — a success noop
        // here since we keep no audit state. Other -1 combos hit
        // the fd lookup and EBADF.
        cchk(ll_restrict(-1, 4) == 0, "flags-only restrict noop");
        cchk(ll_restrict(-1, 4 | 8) == 0, "flags-only TSYNC noop");
        cchk(llerr(ll_restrict(-1, 0), EBADF), "restrict -1 fd EBADF");
        // NO_NEW_PRIVS (flag bit 4): the call itself sets nnp on
        // success — prctl must observe it afterwards.
        cchk(ll_restrict(rs, 16) == 0, "restrict self NNP");
        cchk(syscall(SYS_prctl, 39, 0, 0, 0, 0) == 1,
              "NNP flag set no_new_privs");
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
        // Reparenting out of scope: the destination's MAKE_* denial
        // answers EACCES before REFER/EXDEV is even consulted
        // (upstream gives EACCES precedence). Same-dir moves pass.
        cchk(rename("lltest_a/r1.txt", "lltest_a/r2.txt") == 0, "rename same-dir ok");
        cchk(rename("lltest_a/r2.txt", "lltest_b/r3.txt") == -1
            && errno == EACCES, "rename reparent EACCES");
        // Same-parent link is fine; the cross-parent link clears
        // the MAKE_* EACCES check but rs handles no REFER right,
        // so the reparent still answers EXDEV.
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

    // --- ABI v2 child: REFER cross-directory semantics under rs2.
    // rs2 grants REFER on lltest_a (and the gsub subtree, which
    // additionally grants WRITE_FILE) but not on lltest_b.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs2, 0) == 0, "rs2 restrict self");
        // REFER granted on both parents and no rights gained → a
        // cross-directory reparent succeeds.
        cchk(rename("lltest_a/g5.txt", "lltest_a/gsub2/g6.txt") == 0,
              "reparent in-scope ok");
        // gsub grants WRITE_FILE that gsub2's path lacks → the
        // moved file would gain a handled right → EXDEV.
        cchk(rename("lltest_a/gsub2/g6.txt", "lltest_a/gsub/g7.txt")
            == -1 && errno == EXDEV, "reparent gain EXDEV");
        // lltest_b grants MAKE_REG but not REFER → pure EXDEV.
        cchk(rename("lltest_a/gsub2/g6.txt", "lltest_b/g8.txt")
            == -1 && errno == EXDEV, "reparent no-REFER EXDEV");
        // Same-dir rename skips REFER entirely.
        cchk(rename("lltest_a/gsub2/g6.txt", "lltest_a/gsub2/g9.txt")
            == 0, "same-dir rename ok");
        // Cross-parent hard link follows the same REFER gate.
        cchk(link("lltest_a/gsub2/g9.txt", "lltest_a/l9.txt") == 0,
              "cross-parent link ok");
        if (access("lltest_a/l9.txt", F_OK) == 0)
            unlink("lltest_a/l9.txt");
        cchk(link("lltest_a/gsub2/g9.txt", "lltest_b/l10.txt")
            == -1 && errno == EXDEV, "link no-REFER EXDEV");
        // maybe_remove: overwriting lltest_b/exist.txt needs
        // REMOVE_FILE there — rule C grants only MAKE_REG, so the
        // target-removal EACCES fires before REFER's EXDEV.
        cchk(rename("lltest_a/gsub2/g9.txt", "lltest_b/exist.txt")
            == -1 && errno == EACCES, "rename-over target EACCES");
        // proc/ is synthetic read-only — a vfile planted there
        // would be exempt from every Landlock right, so link and
        // rename into it are EROFS.
        cchk(link("lltest_a/gsub2/g9.txt", "proc/evil") == -1
            && errno == EROFS, "link into proc EROFS");
        cchk(rename("lltest_a/gsub2/g9.txt", "proc/evil2") == -1
            && errno == EROFS, "rename into proc EROFS");
        // A symlink is not a regular file: lltest_a grants MAKE_REG
        // but deliberately not MAKE_SYM, so this must stop at the
        // destination MAKE_SYM check before REFER is considered.
        cchk(rename("lltest_a/gsub2/sym", "lltest_a/sym") == -1
            && errno == EACCES, "symlink rename needs MAKE_SYM");
        _exit(200 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 200,
          "REFER child: reparent ok, gain/no-REFER EXDEV");

    // --- Object-type child: READ_DIR is irrelevant to a regular
    // file being reparented, but relevant to a directory subtree.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_type, 0) == 0, "rs_type restrict self");
        cchk(rename("lltest_ty_src/f", "lltest_ty_dst/f") == 0,
              "file ignores gained READ_DIR");
        cchk(rename("lltest_ty_src/dir", "lltest_ty_dst/dir") == -1
            && errno == EXDEV, "dir gained READ_DIR EXDEV");
        _exit(220 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 220,
          "object-type child: file ok, dir EXDEV");

    // --- Dormant nested-rule child: the destination subtree ceiling
    // must include rules scoped below the destination even when those
    // paths were removed after the rule was added.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_nest, 0) == 0, "rs_nest restrict self");
        cchk(rename("lltest_nsrc/tree", "lltest_ndst/tree") == -1
            && errno == EXDEV, "dormant nested gain EXDEV");
        // Staging under a sibling name must not let a final
        // same-parent rename wake the dormant nested rule.
        cchk(rename("lltest_nsrc/tree", "lltest_ndst/tmp") == 0,
              "nested staging rename ok");
        cchk(rename("lltest_ndst/tmp", "lltest_ndst/tree") == -1
            && errno == EXDEV, "same-parent dormant gain EXDEV");
        _exit(230 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 230,
          "nested-rule child: dormant gain EXDEV");

    // --- Archive victim child: motd.txt has no VFile slot, but
    // renaming over it still replaces the visible file and therefore
    // needs REMOVE_FILE just like a live victim.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_arc, 0) == 0, "rs_arc restrict self");
        cchk(rename("lltest_arcsrc/f", "motd.txt") == -1
            && errno == EACCES, "archive victim needs REMOVE_FILE");
        _exit(240 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 240,
          "archive child: initrd victim EACCES");

    // --- ABI v3 child: TRUNCATE is evaluated against the mask
    // frozen on the OFD at open (file->allowed_access), not the
    // current domain — an fd opened BEFORE restrict keeps it.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        // Opened while unrestricted: the mask records every right.
        int pre = open("lltest_a/t1.txt", O_RDWR);
        cchk(pre >= 0, "pre-domain open ok");
        cchk(ll_restrict(rs3, 0) == 0, "rs3 restrict self");
        // The frozen mask still carries TRUNCATE — upstream's
        // file->allowed_access semantics — and WRITE_FILE is
        // granted on the path, so ftruncate succeeds.
        cchk(pre >= 0 && ftruncate(pre, 0) == 0,
              "pre-open ftruncate ok (frozen mask)");
        if (pre >= 0) close(pre);
        // A fresh open inside the domain gets no TRUNCATE bit on
        // lltest_a — ftruncate/fallocate/truncate(2)/O_TRUNC all
        // deny even though WRITE_FILE is granted.
        int f = open("lltest_a/t1.txt", O_RDWR);
        cchk(f >= 0, "in-domain open ok");
        cchk(f >= 0 && ftruncate(f, 0) == -1 && errno == EACCES,
              "ftruncate no-TRUNCATE EACCES");
        // fallocate has no Landlock TRUNCATE hook upstream — the
        // write-class effect is already covered by WRITE_FILE,
        // which IS granted here, so it succeeds without TRUNCATE.
        cchk(f >= 0
            && syscall(SYS_fallocate, f, 0, 0, 4096) == 0,
            "fallocate not TRUNCATE-gated ok");
        if (f >= 0) close(f);
        cchk(truncate("lltest_a/t1.txt", 0) == -1 && errno == EACCES,
              "truncate(2) no-TRUNCATE EACCES");
        f = open("lltest_a/t1.txt", O_RDWR | O_TRUNC);
        cchk(f < 0 && errno == EACCES, "O_TRUNC open EACCES");
        if (f >= 0) close(f);
        // O_CREAT|O_TRUNC on a NONEXISTENT file creates-then-
        // "truncates" nothing — upstream doesn't require TRUNCATE.
        // The fresh inode's frozen mask still lacks the right, so
        // ftruncate on it denies.
        f = open("lltest_a/tnew.txt", O_RDWR | O_CREAT | O_TRUNC,
                 0644);
        cchk(f >= 0, "O_CREAT|O_TRUNC new file ok");
        cchk(f >= 0 && ftruncate(f, 0) == -1 && errno == EACCES,
              "new-file ftruncate no-TRUNCATE EACCES");
        if (f >= 0) close(f);
        // O_TMPFILE went through security_file_open upstream —
        // the mask evaluates the naming dir. lltest_a grants no
        // TRUNCATE → ftruncate denies; tsub grants it → passes.
        // O_WRONLY keeps the need-mask to WRITE|MAKE_REG.
        f = open("lltest_a", O_WRONLY | O_TMPFILE, 0600);
        cchk(f >= 0, "O_TMPFILE lltest_a open ok");
        cchk(f >= 0 && ftruncate(f, 0) == -1 && errno == EACCES,
              "O_TMPFILE no-TRUNCATE EACCES");
        if (f >= 0) close(f);
        f = open("lltest_a/tsub", O_WRONLY | O_TMPFILE, 0600);
        cchk(f >= 0 && ftruncate(f, 0) == 0,
              "O_TMPFILE tsub ftruncate ok");
        if (f >= 0) close(f);
        // Under tsub the TRUNCATE right IS granted — every form
        // passes.
        f = open("lltest_a/tsub/t2.txt", O_RDWR);
        cchk(f >= 0, "tsub open ok");
        cchk(f >= 0 && ftruncate(f, 0) == 0, "tsub ftruncate ok");
        cchk(f >= 0
            && syscall(SYS_fallocate, f, 0, 0, 4096) == 0,
            "tsub fallocate ok");
        if (f >= 0) close(f);
        cchk(truncate("lltest_a/tsub/t2.txt", 0) == 0,
              "tsub truncate(2) ok");
        f = open("lltest_a/tsub/t2.txt", O_RDWR | O_TRUNC);
        cchk(f >= 0, "tsub O_TRUNC open ok");
        if (f >= 0) close(f);
        // /proc/self/fd share of a TRUNCATE-capable OFD: caller
        // and donor domains agree, so the share keeps the bit.
        f = open("lltest_a/tsub/t2.txt", O_RDWR);
        cchk(f >= 0, "share source open ok");
        if (f >= 0) {
            char pbuf[64];
            snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", f);
            int sf = open(pbuf, O_RDWR);
            cchk(sf >= 0 && ftruncate(sf, 0) == 0,
                  "proc-fd self-share ftruncate ok");
            if (sf >= 0) close(sf);
            close(f);
        }
        _exit(250 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 250,
          "TRUNCATE child: frozen mask ok, ungranted EACCES");

    // --- ABI v4 child: NET_PORT rules gate TCP bind/connect by
    // port and right — bind(0) needs the port-0 wildcard, UDP is
    // untouched (its rights are ABI v10).
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_net, 0) == 0, "rs_net restrict self");
        // Frozen ruleset — a post-restrict NET_PORT add must EBUSY.
        struct ll_netport post = { LL_NET_BIND_TCP, 1234 };
        cchk(llerr(ll_add(rs_net, 2, &post, 0), EBUSY),
              "net add_rule frozen EBUSY");
        struct sockaddr_in pa, da;
        memset(&pa, 0, sizeof pa);
        memset(&da, 0, sizeof da);
        pa.sin_family = AF_INET;
        da.sin_family = AF_INET;
        pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        // bind(0) → ephemeral: only a port-0 BIND rule permits it.
        int s = socket(AF_INET, SOCK_STREAM, 0);
        cchk(s >= 0, "net child tcp socket");
        pa.sin_port = htons(0);
        cchk(s >= 0
            && bind(s, (struct sockaddr *)&pa, sizeof pa) == 0,
            "bind :0 ephemeral ok");
        if (s >= 0) close(s);
        // bind :49090 → BIND granted on that port.
        s = socket(AF_INET, SOCK_STREAM, 0);
        pa.sin_port = htons(49090);
        cchk(s >= 0
            && bind(s, (struct sockaddr *)&pa, sizeof pa) == 0,
            "bind :49090 BIND ok");
        if (s >= 0) close(s);
        // bind :48080 → CONNECT-only rule → EACCES.
        s = socket(AF_INET, SOCK_STREAM, 0);
        pa.sin_port = htons(48080);
        cchk(s >= 0 && bind(s, (struct sockaddr *)&pa, sizeof pa)
            == -1 && errno == EACCES, "bind :48080 EACCES");
        if (s >= 0) close(s);
        // connect :48080 → CONNECT granted; the parent listener
        // completes the loopback handshake (or at least gets past
        // Landlock — any non-EACCES outcome proves the right).
        s = socket(AF_INET, SOCK_STREAM, 0);
        da.sin_port = htons(48080);
        int cr = s >= 0
            ? connect(s, (struct sockaddr *)&da, sizeof da) : -1;
        cchk(cr == 0, "connect :48080 ok");
        if (s >= 0) close(s);
        // Port 47070 got CONNECT then BIND as separate rules — the
        // merge must leave BOTH rights: bind proves the BIND half.
        s = socket(AF_INET, SOCK_STREAM, 0);
        pa.sin_port = htons(47070);
        cchk(s >= 0
            && bind(s, (struct sockaddr *)&pa, sizeof pa) == 0,
            "bind :47070 merged BIND ok");
        if (s >= 0) close(s);
        s = socket(AF_INET, SOCK_STREAM, 0);
        da.sin_port = htons(47070);
        cr = s >= 0
            ? connect(s, (struct sockaddr *)&da, sizeof da) : -1;
        cchk(cr == 0 || (cr == -1 && errno != EACCES),
              "connect :47070 merged CONNECT ok");
        if (s >= 0) close(s);
        // connect :49090 → BIND-only rule → EACCES.
        s = socket(AF_INET, SOCK_STREAM, 0);
        da.sin_port = htons(49090);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&da, sizeof da)
            == -1 && errno == EACCES, "connect :49090 EACCES");
        if (s >= 0) close(s);
        // connect :80 → no rule at all → EACCES.
        s = socket(AF_INET, SOCK_STREAM, 0);
        da.sin_port = htons(80);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&da, sizeof da)
            == -1 && errno == EACCES, "connect :80 EACCES");
        if (s >= 0) close(s);
        // UDP bind is ABI v10 territory — the TCP-only handled mask
        // must not mediate it.
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        pa.sin_port = htons(53);
        cchk(u >= 0
            && bind(u, (struct sockaddr *)&pa, sizeof pa) == 0,
            "udp bind unaffected ok");
        if (u >= 0) close(u);
        // handled_fs==0 → no fs mediation at all: a cross-parent
        // rename is neither REFER-denied nor grant-checked.
        cchk(rename("lltest_netA/nf", "lltest_netB/nf") == 0,
              "net-only layer fs rename ok");
        _exit(255 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 255,
          "net child: port rules enforced");

    // Every earlier child's ruleset is spent — close them so the
    // v5 fixtures below (and the forked children inheriting this
    // fd table) don't hit MAX_FDS.
    close(rs); close(rs8); close(rs2); close(rs_type); close(rs_nest);
    close(rs_arc); close(rs3); close(rs_net); close(lsn); close(frd);

    // --- ABI v5 IOCTL_DEV fixtures: three rulesets differing only
    // in how the device-ioctl right is mediated on "dev" —
    // rs_iog handles+grants it, rs_iod handles but never grants
    // (frozen mask loses the bit), rs_ion doesn't handle it at
    // all (the ~handled auto-grant keeps the bit set). A plain
    // file under lltest_io proves non-devices stay ungated even
    // when a handling layer denied the bit.
    mkdir("lltest_io", 0755);
    tinyfile("lltest_io/f");
    long rs_iog = ll_create(LL_ALL_FS | LL_IOCTL_DEV, 0, 16, 0);
    check(rs_iog >= 0, "create_ruleset v5 IOCTL_DEV grant ok");
    if (rs_iog >= 0) {
        check(ll_rule(rs_iog, "dev",
                      LL_READ_FILE | LL_WRITE_FILE | LL_IOCTL_DEV,
                      O_DIRECTORY) == 0, "rs_iog dev rule ok");
        check(ll_rule(rs_iog, "lltest_io", LL_READ_FILE | LL_WRITE_FILE,
                      O_DIRECTORY) == 0, "rs_iog file rule ok");
    }
    long rs_iod = ll_create(LL_ALL_FS | LL_IOCTL_DEV, 0, 16, 0);
    check(rs_iod >= 0, "create_ruleset v5 IOCTL_DEV deny ok");
    if (rs_iod >= 0) {
        check(ll_rule(rs_iod, "dev", LL_READ_FILE | LL_WRITE_FILE,
                      O_DIRECTORY) == 0, "rs_iod dev rule ok");
        check(ll_rule(rs_iod, "lltest_io", LL_READ_FILE | LL_WRITE_FILE,
                      O_DIRECTORY) == 0, "rs_iod file rule ok");
    }
    long rs_ion = ll_create(LL_ALL_FS, 0, 16, 0);
    check(rs_ion >= 0, "create_ruleset v5 unhandled ok");
    if (rs_ion >= 0) {
        check(ll_rule(rs_ion, "dev", LL_READ_FILE | LL_WRITE_FILE,
                      O_DIRECTORY) == 0, "rs_ion dev rule ok");
        check(ll_rule(rs_ion, "lltest_io", LL_READ_FILE | LL_WRITE_FILE,
                      O_DIRECTORY) == 0, "rs_ion file rule ok");
    }
    // IOCTL_DEV is a file right — a file-scoped rule may carry it,
    // and it must not be EINVAL'd as dir-only.
    int df = open("dev/null", O_PATH);
    check(df >= 0, "open dev/null O_PATH for scope probe");
    if (df >= 0 && rs_iog >= 0) {
        struct ll_beneath fdio = { LL_IOCTL_DEV, df };
        // dev/null is a char device, not a dir — upstream treats a
        // device inode as non-directory, so dir-only rights are
        // EINVAL but IOCTL_DEV (a file right) is accepted.
        check(ll_add(rs_iog, 1, &fdio, 0) == 0,
              "file-scope IOCTL_DEV rule ok");
    }
    if (df >= 0) close(df);

    // --- ABI v5 children: device-ioctl gating on the frozen OFD
    // mask. TCGETS doubles as the ordering probe — on /dev/null it
    // would ENOTTY anyway, so EACCES proves the Landlock hook fires
    // before dispatch. FIONBIO/FIOCLEX are upstream's blanket-
    // permitted set and must pass even when the bit is denied.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        // Open the device BEFORE restricting — the OFD freezes a
        // full mask, like an fd inherited from a pre-sandbox parent.
        int pre = open("dev/null", O_RDWR);
        cchk(pre >= 0, "deny: pre-restrict dev open ok");
        cchk(ll_restrict(rs_iod, 0) == 0, "rs_iod restrict self");
        int d = open("dev/null", O_RDWR);
        cchk(d >= 0, "deny: dev/null open ok"); // optional_access
        // never gates the open itself.
        cchk(d >= 0 && ioctl(d, 0xdeadbeef, 0) == -1
            && errno == EACCES, "deny: unknown ioctl EACCES");
        struct winsize ws;
        cchk(d >= 0 && ioctl(d, TIOCGWINSZ, &ws) == -1
            && errno == EACCES, "deny: TCGETS-class EACCES not ENOTTY");
        int nb = 0;
        cchk(d >= 0 && ioctl(d, FIONBIO, &nb) == 0,
              "deny: FIONBIO exempt ok");
        // FIOCLEX is exempt too — unimplemented here, so it
        // answers ENOTTY at dispatch; EACCES would mean the gate
        // wrongly caught it.
        cchk(d >= 0 && ioctl(d, FIOCLEX) == -1
            && errno == ENOTTY, "deny: FIOCLEX exempt ENOTTY");
        // FIFREEZE is exempt too — it reaches dispatch and answers
        // ENOTTY (unimplemented), never EACCES.
        cchk(d >= 0 && ioctl(d, 0xc0045877, 0) == -1
            && errno == ENOTTY, "deny: FIFREEZE exempt ENOTTY");
        if (d >= 0) close(d);
        // /dev/net/tun mints FdKind::Tun, not Dev — its inode is
        // still S_IFCHR, so the gate must catch it (audit F1).
        int tn = open("dev/net/tun", O_RDWR);
        cchk(tn >= 0, "deny: tun open ok");
        cchk(tn >= 0 && ioctl(tn, 0x400454c8, 0) == -1
            && errno == EACCES, "deny: TUNSETNOCSUM EACCES");
        if (tn >= 0) close(tn);
        // A /proc/self/fd share of the pre-domain device OFD must
        // fail closed: upstream recomputes allowed_access under the
        // caller's domain; ours can't split the shared mask.
        if (pre >= 0) {
            char pbuf[64];
            snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", pre);
            int sh = open(pbuf, O_RDWR);
            cchk(sh == -1 && errno == EACCES,
                  "deny: proc-fd device share EACCES");
            if (sh >= 0) close(sh);
            close(pre);
        }
        // A non-device file is never gated — the denied bit in its
        // mask is irrelevant (upstream !is_device → allow).
        int f = open("lltest_io/f", O_RDONLY);
        cchk(f >= 0 && ioctl(f, 0xdeadbeef, 0) == -1
            && errno == ENOTTY, "deny: regular file ioctl ENOTTY");
        if (f >= 0) close(f);
        _exit(210 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 210,
          "IOCTL_DEV deny child: EACCES + exempt list ok");

    pid = fork();
    if (pid == 0) {
        int cf = 0;
        int pre = open("dev/null", O_RDWR);
        cchk(pre >= 0, "grant: pre-restrict dev open ok");
        cchk(ll_restrict(rs_iog, 0) == 0, "rs_iog restrict self");
        int d = open("dev/null", O_RDWR);
        cchk(d >= 0, "grant: dev/null open ok");
        // Granted → the Landlock gate passes; the unknown request
        // then answers ENOTTY like any unimplemented ioctl.
        cchk(d >= 0 && ioctl(d, 0xdeadbeef, 0) == -1
            && errno == ENOTTY, "grant: ioctl passes ENOTTY");
        struct winsize ws;
        cchk(d >= 0 && ioctl(d, TIOCGWINSZ, &ws) == -1
            && errno == ENOTTY, "grant: winsize non-tty ENOTTY");
        if (d >= 0) close(d);
        // The caller's domain DOES grant IOCTL_DEV on dev — the
        // proc-fd share of the pre-domain OFD must succeed and the
        // shared mask still carries the bit.
        if (pre >= 0) {
            char pbuf[64];
            snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", pre);
            int sh = open(pbuf, O_RDWR);
            cchk(sh >= 0, "grant: proc-fd device share ok");
            cchk(sh >= 0 && ioctl(sh, 0xdeadbeef, 0) == -1
                && errno == ENOTTY, "grant: shared ioctl ENOTTY");
            if (sh >= 0) close(sh);
            close(pre);
        }
        _exit(211 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 211,
          "IOCTL_DEV grant child: mask bit passes ok");

    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_ion, 0) == 0, "rs_ion restrict self");
        int d = open("dev/null", O_RDWR);
        cchk(d >= 0, "unhandled: dev/null open ok");
        // IOCTL_DEV ∉ handled_fs → no layer mediates it: the mask
        // bit stays set and the ioctl reaches dispatch (ENOTTY).
        cchk(d >= 0 && ioctl(d, 0xdeadbeef, 0) == -1
            && errno == ENOTTY, "unhandled: ioctl ENOTTY ok");
        if (d >= 0) close(d);
        _exit(212 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 212,
          "IOCTL_DEV unhandled child: auto-grant ok");

    // The v5 rulesets are spent — free their fd slots before the
    // v6 fixtures so forked children stay under MAX_FDS.
    close(rs_iog);
    close(rs_iod);
    close(rs_ion);

    // --- ABI v6 fixtures: two scope-only rulesets (no fs/net
    // rights — ENOMSG must not fire) and three unscoped unix
    // endpoints the scoped children will probe. The parent's
    // domain stays empty, so every socket it mints carries an
    // empty domain snapshot — the "outside the subtree" server.
    long rs_sig = ll_create6(0, 0, LL_SCOPE_SIGNAL);
    check(rs_sig >= 0, "create_ruleset v6 SIGNAL scope ok");
    long rs_abs = ll_create6(0, 0, LL_SCOPE_ABSTRACT_UNIX_SOCKET);
    check(rs_abs >= 0, "create_ruleset v6 ABSTRACT scope ok");
    int lsn_abs = socket(AF_UNIX, SOCK_STREAM, 0);
    check(lsn_abs >= 0
          && ll_ubind(lsn_abs, "llabs", 5) == 0
          && listen(lsn_abs, 4) == 0,
          "abstract listener llabs ok");
    int dgn_abs = socket(AF_UNIX, SOCK_DGRAM, 0);
    check(dgn_abs >= 0 && ll_ubind(dgn_abs, "lldg", 4) == 0,
          "abstract dgram lldg ok");
    int lsn_pn = socket(AF_UNIX, SOCK_STREAM, 0);
    check(lsn_pn >= 0
          && ll_ubind_path(lsn_pn, "lltest_pn.sock") == 0
          && listen(lsn_pn, 4) == 0,
          "pathname listener ok");

    // A rival child restricted under a DIFFERENT ruleset gives the
    // SIGNAL probe a true sibling subtree — forked from the
    // unscoped parent so its stack shares no node with rs_sig's.
    pid_t rival = -1;
    if (rs_abs >= 0) {
        rival = fork();
        if (rival == 0) {
            ll_restrict(rs_abs, 0);
            for (;;) pause();
        }
    }
    // --- ABI v6 SIGNAL child: kill/sigqueue to a task outside
    // the scoped subtree answers EPERM; targets inside the same
    // domain lineage (self, inherited children, scoped
    // descendants) pass.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_sig, 0) == 0, "rs_sig restrict self");
        // Self is trivially inside the scope.
        cchk(kill((pid_t)syscall(SYS_getpid), 0) == 0,
              "signal self ok");
        // A forked descendant shares our hierarchy nodes — still
        // inside the subtree, so the probe passes.
        pid_t g = fork();
        if (g == 0) {
            for (;;) pause();
        }
        // Parent-only check — the grandchild never falls through the
        // pause loop, so it can't print a spurious FAIL while racing
        // its own SIGKILL (g==0 there is the expected child path).
        cchk(g > 0, "fork domain child");
        if (g > 0) {
            cchk(kill(g, 0) == 0, "signal domain child ok");
            kill(g, 9);
            waitpid(g, NULL, 0);
        }
        // A deeper descendant (extra restrict on top) stays inside.
        pid_t s2 = fork();
        if (s2 == 0) {
            ll_restrict(rs_abs, 0);
            for (;;) pause();
        }
        if (s2 > 0) {
            usleep(10000);
            cchk(kill(s2, 0) == 0, "signal descendant ok");
            kill(s2, 9);
            waitpid(s2, NULL, 0);
        }
        // The unrestricted parent is outside every scoped
        // subtree — even a sig-0 probe must EPERM.
        cchk(kill((pid_t)syscall(SYS_getppid), 0) == -1
            && errno == EPERM, "signal parent EPERM");
        // The rival's domain ([abs@M]) shares no node with ours
        // ([sig@N]) — a true sibling subtree → EPERM.
        if (rival > 0) {
            cchk(kill(rival, 0) == -1 && errno == EPERM,
                  "signal sibling subtree EPERM");
        }
        _exit(201 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 201,
          "SIGNAL child: subtree ok, outside EPERM");
    if (rival > 0) {
        kill(rival, 9);
        waitpid(rival, NULL, 0);
    }

    // --- ABI v6 ABSTRACT_UNIX_SOCKET child: connect/sendto to
    // an abstract peer minted outside the scoped subtree answers
    // EPERM; a listener minted INSIDE the same subtree is reachable.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_abs, 0) == 0, "rs_abs restrict self");
        struct sockaddr_un au;
        memset(&au, 0, sizeof au);
        au.sun_family = AF_UNIX;
        // Stream connect to the parent's abstract listener —
        // the listener's empty domain is outside our subtree.
        au.sun_path[0] = 0;
        memcpy(&au.sun_path[1], "llabs", 6);
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&au,
              offsetof(struct sockaddr_un, sun_path) + 6) == -1
            && errno == EPERM, "connect abstract outside EPERM");
        if (s >= 0) close(s);
        // Unbound abstract name: lookup fails before the scope
        // gate — ENOENT, never EPERM.
        memcpy(&au.sun_path[1], "llnone", 6);
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&au,
              offsetof(struct sockaddr_un, sun_path) + 6) == -1
            && errno == ECONNREFUSED, "connect unbound ECONNREFUSED");
        if (s >= 0) close(s);
        // Pathname sockets are filesystem objects — the abstract
        // scope must not mediate them.
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&(struct sockaddr_un){
                  .sun_family = AF_UNIX,
                  .sun_path = "lltest_pn.sock"},
              sizeof(struct sockaddr_un)) == 0,
              "connect pathname ok");
        if (s >= 0) close(s);
        // Dgram sendto the parent's abstract dgram — EPERM.
        int d = socket(AF_UNIX, SOCK_DGRAM, 0);
        cchk(d >= 0, "dgram socket ok");
        au.sun_path[0] = 0;
        memcpy(&au.sun_path[1], "lldg", 5);
        cchk(d >= 0 && sendto(d, "x", 1, 0,
              (struct sockaddr *)&au,
              offsetof(struct sockaddr_un, sun_path) + 5) == -1
            && errno == EPERM, "sendto abstract outside EPERM");
        // Dgram connect() runs the same gate.
        cchk(d >= 0 && connect(d, (struct sockaddr *)&au,
              offsetof(struct sockaddr_un, sun_path) + 5) == -1
            && errno == EPERM, "dgram connect abstract EPERM");
        if (d >= 0) close(d);
        // Inside the subtree: this child's own abstract listener
        // snapshots OUR domain — a forked grandchild shares the
        // node ids, so its connect must pass the scope gate.
        int ml = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(ml >= 0 && ll_ubind(ml, "llmine", 6) == 0
            && listen(ml, 4) == 0, "own abstract listener ok");
        pid_t g = fork();
        if (g == 0) {
            au.sun_path[0] = 0;
            memcpy(&au.sun_path[1], "llmine", 7);
            int gs = socket(AF_UNIX, SOCK_STREAM, 0);
            int gr = gs >= 0
                ? connect(gs, (struct sockaddr *)&au,
                    offsetof(struct sockaddr_un, sun_path) + 7)
                : -1;
            _exit(gr == 0 ? 0 : 1);
        }
        if (g > 0) {
            int gst = 0;
            waitpid(g, &gst, 0);
            cchk(WIFEXITED(gst) && WEXITSTATUS(gst) == 0,
                  "connect inside subtree ok");
        }
        if (ml >= 0) close(ml);
        // Landlock ptrace restriction (hook_ptrace_access_check):
        // a confined tracer may only attach inside its own domain
        // subtree — the unscoped parent is outside → EPERM; our
        // own child (same domain) and a deeper descendant pass.
        pid_t pt = fork();
        if (pt == 0) {
            for (;;) pause();
        }
        if (pt > 0) {
            usleep(10000);
            cchk(ptrace(PTRACE_ATTACH, (pid_t)syscall(SYS_getppid),
                  0, 0) == -1 && errno == EPERM,
                  "ptrace parent EPERM");
            cchk(ptrace(PTRACE_ATTACH, pt, 0, 0) == 0,
                  "ptrace domain child ok");
            ptrace(PTRACE_DETACH, pt, 0, 0);
            kill(pt, 9);
            waitpid(pt, NULL, 0);
            pid_t pd = fork();
            if (pd == 0) {
                ll_restrict(rs_sig, 0);
                for (;;) pause();
            }
            if (pd > 0) {
                usleep(10000);
                cchk(ptrace(PTRACE_ATTACH, pd, 0, 0) == 0,
                      "ptrace deeper descendant ok");
                ptrace(PTRACE_DETACH, pd, 0, 0);
                kill(pd, 9);
                waitpid(pd, NULL, 0);
            }
        }
        _exit(202 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 202,
          "ABSTRACT child: outside EPERM, inside subtree ok");

    // --- ABI v6 SIGNAL-via-SIGIO child: the F_SETOWN-time domain
    // snapshot gates fown signal delivery — an armed fd whose
    // owner sits outside the scoped subtree drops the signal.
    // The parent installs its SIGUSR1 handler up front so a
    // wrongly-delivered signal is observed, not fatal.
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = usr1_parent;
        sigaction(SIGUSR1, &sa, NULL);
    }
    got_usr1_parent = 0;
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = usr1_self;
        sigaction(SIGUSR1, &sa, NULL);
        cchk(ll_restrict(rs_sig, 0) == 0, "rs_sig restrict self(2)");
        int pfd[2];
        cchk(pipe(pfd) == 0, "sigpipe pipe ok");
        // Arm the READ end: O_ASYNC + owner = the unrestricted
        // parent + F_SETSIG SIGUSR1. The fown domain snapshot is
        // OUR scoped domain; the delivery target (parent) is
        // outside it → the signal must drop.
        fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_ASYNC);
        fcntl(pfd[0], F_SETSIG, SIGUSR1);
        cchk(fcntl(pfd[0], F_SETOWN, (int)syscall(SYS_getppid)) == 0,
              "F_SETOWN parent ok");
        got_usr1_self = 0;
        cchk(write(pfd[1], "x", 1) == 1, "sigio write outside ok");
        usleep(50000);
        // Re-arm to ourselves: same-domain target delivers.
        cchk(fcntl(pfd[0], F_SETOWN, (int)syscall(SYS_getpid)) == 0,
              "F_SETOWN self ok");
        cchk(write(pfd[1], "y", 1) == 1, "sigio write self ok");
        usleep(50000);
        cchk(got_usr1_self >= 1, "sigio self-domain delivered");
        close(pfd[0]);
        close(pfd[1]);
        _exit(203 + cf);
    }
    waitpid(pid, &st, 0);
    usleep(50000);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 203,
          "SIGIO child: self-domain delivered ok");
    check(got_usr1_parent == 0,
          "SIGIO fown: outside-domain signal dropped");

    // --- ABI v8 TSYNC child: restrict_self(TSYNC) must converge
    // every thread of the group on the caller's post-merge domain.
    // A CLONE_THREAD sibling minted BEFORE the restrict keeps the
    // pre-domain stack until the flag forces the sync — its phase-2
    // probe answers EACCES like the caller's own.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        long rs_t = ll_create(LL_ALL_FS, 0, 16, 0);
        cchk(rs_t >= 0, "rs_t create");
        cchk(ll_rule(rs_t, "lltest_a", LL_ALL_FS, 0) == 0,
              "rs_t rule lltest_a");
        ts_phase = 0;
        ts_e1 = ts_e2 = -999;
        ts_n1 = ts_n2 = -999;
        pid_t th = clone(ts_thr, ts_stk + sizeof(ts_stk),
                         CLONE_VM | CLONE_SIGHAND | CLONE_THREAD |
                         CLONE_FILES,
                         0, 0, 0, 0);
        cchk(th > 0, "tsync sibling clone");
        ts_phase = 1;
        for (int i = 0; i < 500 && ts_n1 == -999; i++) usleep(200);
        cchk(ts_e1 == 0, "pre-domain sibling open ok");
        cchk(ts_n1 == 0, "sibling nnp clear pre-sync");
        // Caller arms no_new_privs itself, then TSYNCs WITHOUT the
        // NNP flag — upstream propagates the caller's existing nnp
        // to every sibling (set_no_new_privs = flag || caller nnp).
        cchk(syscall(SYS_prctl, 38, 1, 0, 0, 0) == 0,
              "caller PR_SET_NO_NEW_PRIVS");
        // Flag 8 = LANDLOCK_RESTRICT_SELF_TSYNC.
        cchk(ll_restrict(rs_t, 8) == 0, "TSYNC restrict self");
        int f = open("lltest_root.txt", O_RDONLY);
        cchk(f < 0 && errno == EACCES, "caller restricted by TSYNC");
        if (f >= 0) close(f);
        ts_phase = 2;
        for (int i = 0; i < 500 && ts_n2 == -999; i++) usleep(200);
        cchk(ts_e2 == -EACCES, "sibling converged EACCES");
        cchk(ts_n2 == 1, "sibling nnp propagated by TSYNC");
        _exit(204 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 204,
          "TSYNC child: sibling domain converged");

    // Parent is unrestricted — lltest_b still opens fine.
    int pf = open("lltest_b/in.txt", O_RDWR);
    check(pf >= 0, "parent unrestricted after child restrict_self");
    if (pf >= 0) close(pf);

    // The pre-v5 rulesets were closed before the v5 fixtures; only
    // the three IOCTL_DEV rulesets remain open here.
    close(rs_iog);
    close(rs_iod);
    close(rs_ion);
    // The v6 scope rulesets are spent — their children all ran.
    // Closing them keeps the inherited-fd count under MAX_FDS=16
    // for the v9 children below.
    close(rs_sig);
    close(rs_abs);

    // --- ABI v9 RESOLVE_UNIX fixtures: pathname unix endpoints
    // under llru_root/ (the parent stays unconfined, so each
    // socket's mint-time domain snapshot is empty — "outside the
    // domain" for the restricted children) plus two rulesets: one
    // handling only the right with zero grants, one granting it on
    // the llru_root scope.
    check(mkdir("llru_root", 0755) == 0, "llru_root mkdir ok");
    int lsn_ru = socket(AF_UNIX, SOCK_STREAM, 0);
    check(lsn_ru >= 0
          && ll_ubind_path(lsn_ru, "llru_root/out.sock") == 0
          && listen(lsn_ru, 4) == 0,
          "pathname listener llru_root/out ok");
    int dgn_ru = socket(AF_UNIX, SOCK_DGRAM, 0);
    check(dgn_ru >= 0
          && ll_ubind_path(dgn_ru, "llru_root/d.sock") == 0,
          "pathname dgram llru_root/d ok");
    long rs_ru = ll_create(LL_RESOLVE_UNIX, 0, 16, 0);
    check(rs_ru >= 0, "create_ruleset v9 RESOLVE_UNIX ok");
    long rs_rug = ll_create(LL_RESOLVE_UNIX, 0, 16, 0);
    check(rs_rug >= 0
          && ll_rule(rs_rug, "llru_root", LL_RESOLVE_UNIX, 0) == 0,
          "rs_rug llru_root RESOLVE_UNIX rule ok");

    // --- ABI v9 RESOLVE_UNIX deny child: a layer handling the
    // right with no grants answers EACCES on connect/sendto to a
    // pathname peer outside the domain — unless the listener was
    // minted inside the same domain (unmask_scoped_access). The
    // abstract scope is untouched: no SCOPE flag was claimed.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_ru, 0) == 0, "rs_ru restrict self");
        struct sockaddr_un pu;
        memset(&pu, 0, sizeof pu);
        pu.sun_family = AF_UNIX;
        // Stream connect to the parent's pathname listener —
        // empty creator domain, no path grant → EACCES.
        strcpy(pu.sun_path, "llru_root/out.sock");
        socklen_t plen = offsetof(struct sockaddr_un, sun_path)
                        + strlen("llru_root/out.sock") + 1;
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&pu, plen)
            == -1 && errno == EACCES,
              "connect pathname outside EACCES");
        if (s >= 0) close(s);
        // Dgram sendto + connect to the parent's pathname dgram.
        int d = socket(AF_UNIX, SOCK_DGRAM, 0);
        cchk(d >= 0, "dgram socket ok");
        memset(&pu, 0, sizeof pu);
        pu.sun_family = AF_UNIX;
        strcpy(pu.sun_path, "llru_root/d.sock");
        plen = offsetof(struct sockaddr_un, sun_path)
               + strlen("llru_root/d.sock") + 1;
        cchk(d >= 0 && sendto(d, "x", 1, 0,
              (struct sockaddr *)&pu, plen) == -1
            && errno == EACCES, "sendto pathname outside EACCES");
        cchk(d >= 0 && connect(d, (struct sockaddr *)&pu, plen)
            == -1 && errno == EACCES,
              "dgram connect pathname EACCES");
        if (d >= 0) close(d);
        // Abstract names aren't path lookups — RESOLVE_UNIX must
        // not mediate them, and no SCOPE flag was claimed. A dgram
        // sendto is the clean probe: stream connect to a
        // parent-bound listener can't complete in this kernel
        // (pre-existing limitation the v6 scope probes never
        // exercised), but sendto resolves + delivers directly.
        struct sockaddr_un au;
        memset(&au, 0, sizeof au);
        au.sun_family = AF_UNIX;
        au.sun_path[0] = 0;
        memcpy(&au.sun_path[1], "lldg", 5);
        int d0 = socket(AF_UNIX, SOCK_DGRAM, 0);
        cchk(d0 >= 0 && sendto(d0, "x", 1, 0,
              (struct sockaddr *)&au,
              offsetof(struct sockaddr_un, sun_path) + 5) == 1,
              "sendto abstract unaffected");
        if (d0 >= 0) close(d0);
        // Same-domain server: a listener minted INSIDE our domain
        // snapshots our hierarchy node — connect passes via
        // unmask_scoped_access even with zero path grants.
        int ml = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(ml >= 0
            && ll_ubind_path(ml, "llru_root/mine.sock") == 0
            && listen(ml, 4) == 0, "own pathname listener ok");
        memset(&pu, 0, sizeof pu);
        pu.sun_family = AF_UNIX;
        strcpy(pu.sun_path, "llru_root/mine.sock");
        plen = offsetof(struct sockaddr_un, sun_path)
               + strlen("llru_root/mine.sock") + 1;
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&pu, plen)
            == 0, "connect same-domain pathname ok");
        if (s >= 0) close(s);
        if (ml >= 0) close(ml);
        _exit(205 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 205,
          "RESOLVE_UNIX child: outside EACCES, same-domain ok");

    // --- ABI v9 RESOLVE_UNIX grant child: the llru_root PATH_BENEATH
    // rule grants the right on every socket path beneath it —
    // connect succeeds there but still answers EACCES on
    // lltest_pn.sock, which sits outside the granted scope.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_rug, 0) == 0, "rs_rug restrict self");
        struct sockaddr_un pu;
        memset(&pu, 0, sizeof pu);
        pu.sun_family = AF_UNIX;
        int s;
        strcpy(pu.sun_path, "llru_root/out.sock");
        socklen_t plen = offsetof(struct sockaddr_un, sun_path)
                        + strlen("llru_root/out.sock") + 1;
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&pu, plen)
            == 0, "connect granted scope ok");
        if (s >= 0) close(s);
        memset(&pu, 0, sizeof pu);
        pu.sun_family = AF_UNIX;
        strcpy(pu.sun_path, "lltest_pn.sock");
        plen = offsetof(struct sockaddr_un, sun_path)
               + strlen("lltest_pn.sock") + 1;
        s = socket(AF_UNIX, SOCK_STREAM, 0);
        cchk(s >= 0 && connect(s, (struct sockaddr *)&pu, plen)
            == -1 && errno == EACCES,
              "connect outside granted scope EACCES");
        if (s >= 0) close(s);
        _exit(206 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 206,
          "RESOLVE_UNIX grant child: scope prefix ok");
    close(rs_ru);
    close(rs_rug);

    // --- ABI v10 UDP fixtures: a ruleset granting BIND_UDP on the
    // ephemeral wildcard (port 0) and CONNECT_SEND_UDP on :5555 —
    // every other port/operation must answer EACCES — plus a
    // parent-bound UDP socket on :4444 for the already-bound
    // autobind exemption (a socket bound before the domain never
    // pretends bind(0) again).
    long rs_udp = ll_create(0,
        LL_NET_BIND_UDP | LL_NET_CONNECT_SEND_UDP, 16, 0);
    check(rs_udp >= 0, "create_ruleset v10 UDP ok");
    struct ll_netport rb0 = { LL_NET_BIND_UDP, 0 };
    check(ll_add(rs_udp, 2, &rb0, 0) == 0,
          "rs_udp bind-wildcard rule ok");
    struct ll_netport rc5 = { LL_NET_CONNECT_SEND_UDP, 5555 };
    check(ll_add(rs_udp, 2, &rc5, 0) == 0,
          "rs_udp connect-5555 rule ok");
    // Second ruleset for the autobind-deny probes: BIND_UDP is
    // handled but granted NOWHERE — every autobind and explicit
    // bind answers EACCES — while CONNECT_SEND_UDP on :5555 still
    // passes, isolating the bound-socket exemption.
    long rs_udp2 = ll_create(0,
        LL_NET_BIND_UDP | LL_NET_CONNECT_SEND_UDP, 16, 0);
    check(rs_udp2 >= 0, "create_ruleset v10 UDP-nogrant ok");
    struct ll_netport rc5b = { LL_NET_CONNECT_SEND_UDP, 5555 };
    check(ll_add(rs_udp2, 2, &rc5b, 0) == 0,
          "rs_udp2 connect-5555 rule ok");
    int udp_pre = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in pb;
    memset(&pb, 0, sizeof pb);
    pb.sin_family = AF_INET;
    pb.sin_port = htons(4444);
    pb.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    check(udp_pre >= 0
          && bind(udp_pre, (struct sockaddr *)&pb, sizeof pb) == 0,
          "parent UDP :4444 bound ok");

    // --- ABI v10 UDP child: bind/connect/sendto all gate on the
    // remote/local port; unbound sockets autobind through the
    // port-0 BIND_UDP wildcard; a pre-bound socket skips autobind.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_udp, 0) == 0, "rs_udp restrict self");
        struct sockaddr_in pa;
        memset(&pa, 0, sizeof pa);
        pa.sin_family = AF_INET;
        pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        // bind :4444 — no BIND_UDP rule on that port → EACCES
        // (fires before the parent's bound socket could matter).
        pa.sin_port = htons(4444);
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && bind(u, (struct sockaddr *)&pa,
              sizeof pa) == -1 && errno == EACCES,
              "udp bind :4444 EACCES");
        if (u >= 0) close(u);
        // bind :0 — the port-0 rule is the ephemeral wildcard.
        pa.sin_port = htons(0);
        u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && bind(u, (struct sockaddr *)&pa,
              sizeof pa) == 0, "udp bind :0 wildcard ok");
        if (u >= 0) close(u);
        // connect :5555 — CONNECT_SEND_UDP granted; the unbound
        // socket autobinds via the port-0 wildcard → ok.
        pa.sin_port = htons(5555);
        u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && connect(u, (struct sockaddr *)&pa,
              sizeof pa) == 0, "udp connect :5555 ok");
        // A connected socket's plain send() reuses the gated peer.
        cchk(u >= 0 && send(u, "z", 1, 0) == 1,
              "connected udp send ok");
        if (u >= 0) close(u);
        // connect :6666 — no CONNECT_SEND_UDP rule → EACCES,
        // ahead of routing like the TCP arm.
        pa.sin_port = htons(6666);
        u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && connect(u, (struct sockaddr *)&pa,
              sizeof pa) == -1 && errno == EACCES,
              "udp connect :6666 EACCES");
        if (u >= 0) close(u);
        // sendto :5555 on a fresh socket — dest right granted,
        // autobind via the wildcard → the datagram goes out.
        pa.sin_port = htons(5555);
        u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && sendto(u, "x", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == 1,
              "udp sendto :5555 ok");
        // sendto :6666 → EACCES before any protocol check.
        pa.sin_port = htons(6666);
        cchk(u >= 0 && sendto(u, "x", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == -1
            && errno == EACCES, "udp sendto :6666 EACCES");
        if (u >= 0) close(u);
        // The parent-bound :4444 socket skips autobind entirely —
        // the dest right still gates :6666 but :5555 sends.
        pa.sin_port = htons(5555);
        cchk(udp_pre >= 0 && sendto(udp_pre, "y", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == 1,
              "prebound udp sendto :5555 ok");
        pa.sin_port = htons(6666);
        cchk(udp_pre >= 0 && sendto(udp_pre, "y", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == -1
            && errno == EACCES, "prebound udp sendto :6666 EACCES");
        _exit(207 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 207,
          "UDP child: bind/connect/sendto gates ok");

    // --- ABI v10 autobind-deny child: rs_udp2 handles BIND_UDP
    // with zero grants, so the port-0 autobind check fails —
    // unbound sockets can't connect or send at all, while the
    // parent-bound :4444 socket (bound before the domain) skips
    // autobind and still passes on the granted :5555 dest.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_udp2, 0) == 0, "rs_udp2 restrict self");
        struct sockaddr_in pa;
        memset(&pa, 0, sizeof pa);
        pa.sin_family = AF_INET;
        pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        // bind :0 — BIND_UDP handled, port-0 ungranted → EACCES.
        pa.sin_port = htons(0);
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && bind(u, (struct sockaddr *)&pa,
              sizeof pa) == -1 && errno == EACCES,
              "nogrant udp bind :0 EACCES");
        if (u >= 0) close(u);
        // connect :5555 on an UNBOUND socket — the dest right is
        // granted but the autobind BIND_UDP-0 check denies.
        pa.sin_port = htons(5555);
        u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && connect(u, (struct sockaddr *)&pa,
              sizeof pa) == -1 && errno == EACCES,
              "nogrant udp connect autobind EACCES");
        if (u >= 0) close(u);
        // sendto :5555 unbound — same autobind denial.
        u = socket(AF_INET, SOCK_DGRAM, 0);
        cchk(u >= 0 && sendto(u, "x", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == -1
            && errno == EACCES, "nogrant udp sendto autobind EACCES");
        if (u >= 0) close(u);
        // The pre-bound :4444 socket skips autobind entirely:
        // sendto probes run BEFORE connect (a connected socket
        // rejects an explicit-dest sendto with EISCONN).
        cchk(udp_pre >= 0 && sendto(udp_pre, "y", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == 1,
              "prebound udp sendto :5555 ok");
        pa.sin_port = htons(6666);
        cchk(udp_pre >= 0 && sendto(udp_pre, "y", 1, 0,
              (struct sockaddr *)&pa, sizeof pa) == -1
            && errno == EACCES, "prebound udp sendto :6666 EACCES");
        // connect :5555 last — CONNECT_SEND_UDP granted, the
        // bound socket skips autobind → ok.
        pa.sin_port = htons(5555);
        cchk(udp_pre >= 0 && connect(udp_pre,
              (struct sockaddr *)&pa, sizeof pa) == 0,
              "prebound udp connect :5555 ok");
        _exit(208 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 208,
          "UDP autobind child: bound exemption ok");
    close(rs_udp);
    close(rs_udp2);
    if (udp_pre >= 0) close(udp_pre);

    // --- ABI v12 NAMESPACE enforcement child: rs_ns allows only
    // CLONE_NEWUTS|CLONE_NEWIPC — every other ns type answers
    // EPERM at unshare AND at clone, on both syscall paths.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        // nsfds opened BEFORE the unshares pin the root slots —
        // setns probes below join them back (or get denied).
        int nsfd_uts = open("/proc/self/ns/uts", O_RDONLY);
        int nsfd_ipc = open("/proc/self/ns/ipc", O_RDONLY);
        int nsfd_net = open("/proc/self/ns/net", O_RDONLY);
        int nsfd_mnt = open("/proc/self/ns/mnt", O_RDONLY);
        int nsfd_pid = open("/proc/self/ns/pid", O_RDONLY);
        cchk(ll_restrict(rs_ns, 0) == 0, "rs_ns restrict self");
        cchk(unshare(CLONE_NEWUTS) == 0, "ns child unshare UTS ok");
        cchk(unshare(CLONE_NEWIPC) == 0, "ns child unshare IPC ok");
        cchk(unshare(CLONE_NEWNET) == -1 && errno == EPERM,
              "ns child unshare NET EPERM");
        cchk(unshare(CLONE_NEWPID) == -1 && errno == EPERM,
              "ns child unshare PID EPERM");
        cchk(unshare(CLONE_NEWNS) == -1 && errno == EPERM,
              "ns child unshare NS EPERM");
        // clone(2) with a denied ns flag → EPERM before fork.
        cchk(syscall(SYS_clone, CLONE_NEWNET | 17, 0, 0, 0, 0)
              == -1 && errno == EPERM,
              "ns child clone NET EPERM");
        // clone3 reaches the same gate through sys_clone_g.
        {
            struct {
                uint64_t flags, pidfd, ctid, ptid, exit_sig;
                uint64_t stack, stack_size, tls, set_tid,
                         set_tid_size, cgroup;
            } ca;
            memset(&ca, 0, sizeof ca);
            ca.flags = CLONE_NEWNET;
            ca.exit_sig = 17; // SIGCHLD
            cchk(syscall(435, &ca, 88) == -1 && errno == EPERM,
                  "ns child clone3 NET EPERM");
        }
        // Non-ns unshare flags still pass — no permission handled.
        cchk(unshare(CLONE_FILES) == 0, "ns child unshare FILES ok");
        // Mount-fd acquisition allocates an anonymous mnt ns
        // upstream (open_tree CLONE / fsmount) → NAMESPACE_USE.
        cchk(mkdir("/t_nsot", 0755) == 0 || errno == EEXIST,
              "ns child mkdir ok");
        cchk(syscall(165, "tmpfs", "/t_nsot", "tmpfs", 0, 0) == 0,
              "ns child mount tmpfs ok");
        errno = 0;
        cchk(syscall(428, AT_FDCWD, "/t_nsot", 1) == -1
              && errno == EPERM,
              "ns child open_tree clone EPERM");
        // Non-clone open_tree mints no namespace → still allowed.
        {
            int mf = syscall(428, AT_FDCWD, "/t_nsot", 0);
            cchk(mf >= 0, "ns child open_tree ref ok");
            if (mf >= 0) close(mf);
        }
        {
            int ff = syscall(430, "tmpfs", 0);
            cchk(ff >= 0, "ns child fsopen ok");
            if (ff >= 0) {
                syscall(431, ff, 1, "source", "x", 0);
                syscall(431, ff, 6, 0, 0, 0); // CMD_CREATE
                errno = 0;
                cchk(syscall(432, ff, 0, 0) == -1
                      && errno == EPERM,
                      "ns child fsmount EPERM");
                close(ff);
            }
        }
        // setns is Landlock's namespace_install hook — the same
        // NAMESPACE_USE aggregate gates creation. Allowed kinds
        // (UTS/IPC) join their pinned root slots; every other type
        // answers EPERM before any slot moves.
        cchk(nsfd_uts >= 0 && syscall(308, nsfd_uts, 0) == 0,
              "ns child setns UTS ok");
        cchk(nsfd_ipc >= 0 && syscall(308, nsfd_ipc, 0) == 0,
              "ns child setns IPC ok");
        errno = 0;
        cchk(nsfd_net >= 0 && syscall(308, nsfd_net, 0) == -1
              && errno == EPERM,
              "ns child setns NET EPERM");
        errno = 0;
        cchk(nsfd_mnt >= 0 && syscall(308, nsfd_mnt, 0) == -1
              && errno == EPERM,
              "ns child setns MNT EPERM");
        errno = 0;
        cchk(nsfd_pid >= 0 && syscall(308, nsfd_pid, 0) == -1
              && errno == EPERM,
              "ns child setns PID EPERM");
        _exit(209 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 209,
          "ns child: unshare/clone gates ok");
    close(rs_ns);

    // --- ABI v13 CAPABILITY rule probes: type 4 needs a ruleset
    // handling CAPABILITY_USE; permissions must be exactly 2;
    // flags are rejected outright; bits above CAP_LAST_CAP (40)
    // mask off silently.
    // Created HERE, not with the other ruleset probes: the parent
    // holds 14 fds at the first forked child, and MAX_FDS is 16 —
    // creating rs_cap/rs_capall early filled the table (16/16) so
    // every sandboxed child hit EMFILE on its first open (run-627).
    // By now rs/rs8/rs2/rs_net/lsn/frd are all closed, so the two
    // extra fds cost nothing.
    long rs_cap = ll_create56(0, 0, 0, 0, 0, 0, LL_PERM_CAPABILITY_USE);
    check(rs_cap >= 0, "create_ruleset CAPABILITY_USE-only ok");
    long rs_capf = ll_create56(LL_ALL_FS, 0, 0, 0, 0, 0, 0);
    check(rs_capf >= 0, "create_ruleset fs-no-cap-perm ok");
    long rs_capall = ll_create56(0, 0, 0, 0, 0, 0, LL_PERM_CAPABILITY_USE);
    check(rs_capall >= 0, "create_ruleset cap-all ruleset ok");
    if (rs_cap >= 0 && rs_capf >= 0 && rs_capall >= 0) {
        struct ll_caprule cr = { LL_PERM_CAPABILITY_USE,
                                 1ULL << CAP_SYS_CHROOT, 0 };
        struct ll_caprule cz = { LL_PERM_CAPABILITY_USE, 0, 0 };
        struct ll_caprule cq_ = { 0, 1ULL << CAP_SYS_CHROOT, 0 };
        struct ll_caprule cb = { 1, 1ULL << CAP_SYS_CHROOT, 0 };
        struct ll_caprule cquiet = { LL_PERM_CAPABILITY_USE, 0,
                                     1ULL << CAP_SYS_ADMIN };
        struct ll_caprule cbig = { LL_PERM_CAPABILITY_USE,
                                   1ULL << 41, 0 };
        check(llerr(ll_add(rs_capf, 4, &cr, 0), EINVAL),
              "cap rule without handled perm EINVAL");
        check(llerr(ll_add(rs_cap, 4, &cr, 1), EINVAL),
              "cap rule QUIET flag EINVAL");
        check(llerr(ll_add(rs_cap, 4, &cz, 0), ENOMSG),
              "cap rule empty caps ENOMSG");
        check(llerr(ll_add(rs_cap, 4, &cq_, 0), ENOMSG),
              "cap rule zero perms ENOMSG");
        check(llerr(ll_add(rs_cap, 4, &cb, 0), EINVAL),
              "cap rule wrong perms EINVAL");
        check(llerr(ll_add(rs_cap, 5, &cr, 0), EINVAL),
              "cap rule type 5 EINVAL");
        check(ll_add(rs_cap, 4, &cr, 0) == 0,
              "cap rule allow CHROOT ok");
        check(ll_add(rs_cap, 4, &cquiet, 0) == 0,
              "cap rule quiet-only ok");
        // Bit 41 is above CAP_LAST_CAP — raw nonzero, so the rule
        // succeeds but grants nothing (forward compat).
        check(ll_add(rs_cap, 4, &cbig, 0) == 0,
              "cap rule unknown-cap bit ok");
        // One all-caps rule proves the positive path for every
        // gate at once in the allow child below.
        struct ll_caprule call = { LL_PERM_CAPABILITY_USE,
                                   0x1ffffffffffULL, 0 };
        check(ll_add(rs_capall, 4, &call, 0) == 0,
              "cap rule allow-all ok");
        close(rs_capf);
        // rs_cap / rs_capall stay open — the enforcement children
        // restrict them.
    }

    // --- ABI v13 CAPABILITY enforcement: a uid-1000 victim the
    // cap children signal/ptrace/affinity against — forked from
    // the unrestricted parent, setuid confirmed over a pipe before
    // any cap child runs (a root victim would pass the probes
    // without exercising CAP_KILL/CAP_SYS_PTRACE/CAP_SYS_NICE).
    mkdir("/t_caproot", 0755);
    mkdir("/t_capmnt", 0755);
    int vpipe[2];
    int victim_ok = 0;
    pid_t victim = -1;
    if (pipe(vpipe) == 0) {
        victim = fork();
        if (victim == 0) {
            close(vpipe[0]);
            if (setuid(1000) == 0) {
                char b = 1;
                if (write(vpipe[1], &b, 1) != 1) _exit(99);
            } else {
                _exit(99);
            }
            close(vpipe[1]);
            sleep(30);
            _exit(0);
        }
        close(vpipe[1]);
        char vb = 0;
        if (read(vpipe[0], &vb, 1) == 1 && vb == 1) victim_ok = 1;
        close(vpipe[0]);
    }
    check(victim_ok, "cap victim setuid(1000) confirmed");

    // --- ABI v13 CAPABILITY enforcement child (deny): rs_cap
    // allows only CAP_SYS_CHROOT — every other exercised
    // capability answers EPERM/EACCES.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_cap, 0) == 0, "cap child restrict self");
        // mount needs CAP_SYS_ADMIN.
        errno = 0;
        cchk(syscall(165, "tmpfs", "/t_capmnt", "tmpfs", 0, 0) == -1
              && errno == EPERM, "cap child mount EPERM");
        // unshare(CLONE_NEWNET) needs CAP_SYS_ADMIN (the ns type
        // itself is unhandled — only the capability gate fires).
        cchk(unshare(CLONE_NEWNET) == -1 && errno == EPERM,
              "cap child unshare NET EPERM");
        // setuid/setgid/setgroups to a foreign id need
        // CAP_SETUID/CAP_SETGID.
        errno = 0;
        cchk(setuid(1000) == -1 && errno == EPERM,
              "cap child setuid EPERM");
        errno = 0;
        cchk(setgid(1000) == -1 && errno == EPERM,
              "cap child setgid EPERM");
        errno = 0;
        cchk(setgroups(0, NULL) == -1 && errno == EPERM,
              "cap child setgroups EPERM");
        // Cross-uid signal/affinity/ptrace need CAP_KILL /
        // CAP_SYS_NICE / CAP_SYS_PTRACE.
        if (victim_ok) {
            errno = 0;
            cchk(kill(victim, 0) == -1 && errno == EPERM,
                  "cap child kill EPERM");
            {
                unsigned long m = 1;
                errno = 0;
                cchk(syscall(SYS_sched_setaffinity, victim, 8, &m)
                          == -1 && errno == EPERM,
                      "cap child setaffinity EPERM");
            }
            errno = 0;
            cchk(ptrace(PTRACE_ATTACH, victim, 0, 0) == -1
                  && errno == EPERM, "cap child ptrace EPERM");
        }
        // Lowering nice needs CAP_SYS_NICE (setpriority answers
        // EACCES for it, like upstream).
        errno = 0;
        cchk(syscall(SYS_setpriority, 0, 0, -1) == -1
              && errno == EACCES, "cap child setpriority EACCES");
        // settimeofday needs CAP_SYS_TIME — tv==NULL is the inert
        // timezone-only form (no wall-clock change). Raw syscall:
        // musl's settimeofday(NULL, NULL) dereferences tv and
        // SIGSEGVs in userspace before reaching the kernel.
        errno = 0;
        cchk(syscall(SYS_settimeofday, 0, 0) == -1 && errno == EPERM,
              "cap child settimeofday EPERM");
        // reboot needs CAP_SYS_BOOT (denied before any reset).
        errno = 0;
        cchk(syscall(SYS_reboot, 0xfee1dead, 672274793, 0x01234567)
                  == -1 && errno == EPERM, "cap child reboot EPERM");
        // acct needs CAP_SYS_PACCT ("" disables — gate fires first).
        errno = 0;
        cchk(acct("") == -1 && errno == EPERM,
              "cap child acct EPERM");
        // syslog read needs CAP_SYSLOG.
        {
            char sb[16];
            errno = 0;
            cchk(syscall(SYS_syslog, 3, sb, sizeof sb) == -1
                  && errno == EPERM, "cap child syslog EPERM");
        }
        // chroot is the one allowed capability — last, since it
        // re-roots every later absolute path.
        cchk(chroot("/t_caproot") == 0, "cap child chroot ok");
        _exit(213 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 213,
          "cap child: denied caps EPERM, CHROOT ok");
    close(rs_cap);

    // --- ABI v13 CAPABILITY enforcement child (allow): rs_capall
    // allows every capability — the same gates pass.
    pid = fork();
    if (pid == 0) {
        int cf = 0;
        cchk(ll_restrict(rs_capall, 0) == 0, "capall child restrict");
        cchk(syscall(165, "tmpfs", "/t_capmnt", "tmpfs", 0, 0) == 0,
              "capall child mount ok");
        cchk(unshare(CLONE_NEWNET) == 0, "capall child unshare ok");
        if (victim_ok) {
            cchk(kill(victim, 0) == 0, "capall child kill ok");
            {
                unsigned long m = 1;
                cchk(syscall(SYS_sched_setaffinity, victim, 8, &m) == 0,
                      "capall child setaffinity ok");
            }
        }
        cchk(syscall(SYS_setpriority, 0, 0, -1) == 0,
              "capall child setpriority ok");
        // Raw syscall — musl's settimeofday(NULL, NULL) SIGSEGVs
        // (see the deny child above).
        cchk(syscall(SYS_settimeofday, 0, 0) == 0,
              "capall child settimeofday ok");
        cchk(syscall(SYS_reboot, 0xfee1dead, 672274793, 0x89abcdef) == 0,
              "capall child reboot CAD_ON ok");
        cchk(acct("") == 0, "capall child acct ok");
        {
            char sb[16];
            cchk(syscall(SYS_syslog, 3, sb, sizeof sb) >= 0,
                  "capall child syslog ok");
        }
        cchk(setgroups(0, NULL) == 0, "capall child setgroups ok");
        cchk(chroot("/t_caproot") == 0, "capall child chroot ok");
        // setuid/setgid last — they drop root.
        cchk(setgid(1000) == 0, "capall child setgid ok");
        cchk(setuid(1000) == 0, "capall child setuid ok");
        _exit(214 + cf);
    }
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 214,
          "capall child: allowed caps pass");
    close(rs_capall);

    // The victim slept through both cap children — reap it now.
    if (victim > 0) {
        kill(victim, SIGKILL);
        waitpid(victim, &st, 0);
    }

    // Leave the fs as found — live vfiles/vdirs pin kernel memory
    // past the frame-accounting window. Both source and destination
    // names are cleaned where a denied regression probe would have
    // moved the object had the kernel regressed.
    unlink("lltest_a/in.txt");
    unlink("lltest_a/l1.txt");
    unlink("lltest_a/new.txt");
    unlink("lltest_a/r2.txt");
    unlink("lltest_a/s.sh");
    unlink("lltest_a/gsub2/g9.txt");
    unlink("lltest_a/gsub2/sym");
    unlink("lltest_a/t1.txt");
    unlink("lltest_a/tnew.txt");
    unlink("lltest_a/tsub/t2.txt");
    rmdir("lltest_a/tsub");
    rmdir("lltest_a/sub");
    rmdir("lltest_a/gsub2");
    rmdir("lltest_a/gsub");
    rmdir("lltest_a");
    unlink("lltest_b/in.txt");
    unlink("lltest_b/exist.txt");
    rmdir("lltest_b");
    unlink("lltest_root.txt");
    unlink("lltest_ty_src/f");
    unlink("lltest_ty_dst/f");
    rmdir("lltest_ty_src/dir");
    rmdir("lltest_ty_dst/dir");
    rmdir("lltest_ty_src");
    rmdir("lltest_ty_dst");
    // The nested-rule child stages lltest_nsrc/tree at
    // lltest_ndst/tmp; clean whichever name the tree ended under.
    unlink("lltest_ndst/tmp/inner");
    rmdir("lltest_ndst/tmp");
    unlink("lltest_nsrc/tree/inner");
    rmdir("lltest_nsrc/tree");
    unlink("lltest_ndst/tree/inner");
    rmdir("lltest_ndst/tree");
    rmdir("lltest_nsrc");
    rmdir("lltest_ndst");
    // v9 unix-socket names are metadata-only — the dir is empty.
    rmdir("llru_root");
    // The cap children re-rooted into /t_caproot (empty dir);
    // /t_capmnt stays a tmpfs mount like the ns child's /t_nsot.
    rmdir("/t_caproot");
    unlink("lltest_arcsrc/f");
    rmdir("lltest_arcsrc");
    unlink("lltest_io/f");
    rmdir("lltest_io");
    unlink("lltest_netB/nf");
    rmdir("lltest_netA");
    rmdir("lltest_netB");
    printf("lltest: %s\n", fails ? "FAILURES" : "all ok");
    return fails;
}
