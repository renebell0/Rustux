// userns-oracle.c — HOST-side ground truth recorder for Rustux rung U1
// (run-608). NOT part of the kernel. Runs on host Linux and prints
// deterministic observations of user-namespace semantics from
// user_namespaces(7) + the kernel's actual answers.
//
// Recorded 2026-12-10 on this host (itself a userns: uid_map
// "0 131072 65536"). All probes run as uid/gid 65534 (nobody) so the
// unprivileged rules are exercised for real. The mapping is always
// written by the PARENT via /proc/<pid>/uid_map — a process may NOT
// write its own map (self-write -> EPERM, verified).
//
// Key recorded rules (each `check` below is one recorded case):
//  R1  unshare/clone CLONE_NEWUSER are unprivileged (nobody: OK)
//  R2  fresh ns: no map -> euid/egid read as overflow 65534;
//      uid_map/gid_map read EMPTY (0 bytes); setgroups reads "allow"
//  R3  capget pre-map: eff=prm=0 (creator holds NO caps unmapped)
//  R4  self-write uid_map -> EPERM, with one refinement (2026-12-10):
//      the block is file_ns_capable(file, target, CAP_SYS_ADMIN) on
//      the OPENER's creds, not on the writer's ns: a root creator
//      that opens its own map AFTER entering the ns writes OK
//      (single-extent own-euid path); the same writer with the file
//      opened BEFORE the unshare gets EPERM; a nobody opener gets
//      EPERM either way. Parent-write (R5) is the normal path.
//  R5  parent writes child uid_map "0 <own-euid> 1" -> OK;
//      double write -> EPERM; readback "%10u %10u %10u"
//  R6  gid_map w/o setgroups=deny -> EPERM (unprivileged writer);
//      setgroups deny -> OK, reads "deny"; then gid_map -> OK
//  R7  setgroups(2) after gid_map written -> EPERM. RESOLVED
//      2026-12-10 (was OPEN): the gate is userns_may_setgroups =
//      gid_map-written && USERNS_SETGROUPS_ALLOWED; see R15.
//  R8  capget post-map: the sets are INHERITED creds, NOT granted by
//      the map (nobody-parent's child: eff=prm=0 even as euid 0 in
//      its ns; a root-parent's child: full). Exercisable caps follow
//      capget, not /proc status: the nobody-child's sethostname and
//      unshare(NEWUTS) both EPERM. REFINED 2026-12-10: clone-born
//      and unshare-born children behave the SAME (capget follows the
//      creator in both cases; verified post-map, same child).
//      /proc/<pid>/status still shows CapEff/CapPrm FULL for the
//      nobody-child whose capget reads 0 — status shows the cred's
//      sets as assigned by set_cred_user_ns, capget/exercisable show
//      the inherited view; the internal masking mechanism is
//      needs_validation. Rustux model: per-task cap_prm/cap_eff
//      (inherited at ns creation/fork, updated only by setuid-family
//      and exec); status Cap* stays FULL (collapsed model, K1 owns
//      real cap sets).
//  R9  /proc/<pid>/status in mapped ns: Uid/Gid 0 0 0 0, CapBnd full
//  R10 ns ioctls (correct numbers, nsfs.h): NS_GET_USERNS=0xb701 -> fd,
//      NS_GET_PARENT=0xb702 -> fd, NS_GET_NSTYPE=0xb703 -> 0x10000000,
//      NS_GET_OWNER_UID=0xb704(&u32) -> 0, owner = creator euid in
//      the CALLER's ns (from_kuid_munged: unmapped -> 65534)
//  R11 inside-uid-0 is NOT root outside: inner-0 open() of a 0600
//      file owned by the outer uid -> EACCES
//  R12 nested creation needs a MAPPED euid AND egid in the parent ns
//      (kuid_has_mapping + kgid_has_mapping): from an unmapped ns,
//      clone/unshare CLONE_NEWUSER -> EPERM; from a mapped ns -> OK
//      and the new child starts unmapped (euid 65534). A root-child
//      with uid_map but NO gid_map gets EPERM on nested creation
//      (egid unmapped) — verified 2026-12-10.
//  R13 opening /proc/self/ns/user from inside an unmapped ns ->
//      EACCES (mechanism not derived; recorded as divergence watch)
//  R14 parent-write to an UNSHARE-born child -> EPERM (open OK,
//      write EPERM); parent-write to a CLONE-born child -> OK.
//      Same parent, same map, same everything — the only difference
//      is how the child got its ns. Mechanism needs_validation
//      (suspected: unshare clears dumpable, 7.0 map write requires
//      ptrace access; NOT confirmed — the dumpable capture itself
//      raced). Rustux U1 follows the 5.15 map_write rules and does
//      NOT reproduce R14: known divergence, K2 follow-up. The kernel
//      test uses CLONE-born children for parent-write cases.
//  R15 setgroups gate, RESOLVED 2026-12-10 (upstream
//      user_namespace.c, 5.15, matches all host observations):
//      userns_may_setgroups(ns) = gid_map-written &&
//      (ns->flags & USERNS_SETGROUPS_ALLOWED). The flag is inherited
//      from the parent at creation (init ns has it set); "deny"
//      clears it one-way (deny after gid_map -> EPERM; "allow" after
//      deny -> EPERM). A privileged gid_map write without deny keeps
//      the flag set, so setgroups stays allowed. sys_setgroups
//      needs CAP_SETGID in the own ns + userns_may_setgroups; each
//      gid must map via the caller's gid_map (unmapped -> EINVAL).
//  R16 map_write order (5.15, matches host): single-write EPERM,
//      then file_ns_capable EPERM, then parse EINVAL (count >=
//      PAGE_SIZE or ppos != 0 -> EINVAL), then permission EPERM,
//      then lower-translation EPERM (every lower range must be
//      contained in the parent map).
//  R17 file_ns_capable double-walk (derived 2026-12-10, fits all
//      probe cells): the file's opener creds must have CAP_SYS_ADMIN
//      in the target ns — walk target ns up to the opener's ns
//      (must reach), then walk the opener's ns up to the WRITER's
//      ns (must reach), then the opener's effective caps must hold
//      the cap. Plus the seq_ns rule: the opener's ns must be the
//      target ns or the target's parent (grandparent write -> EPERM).
//  R18 map readback: the `lower` column is translated in the
//      PARENT ns's coords when the reader is in the target ns
//      itself, else in the reader's ns coords (from_kuid: unmapped
//      prints 4294967295).
//  R19 setns(USER) install: EINVAL if target == current ns; EINVAL
//      if threaded (mm_users > 1) or shared fs; EPERM unless
//      CAP_SYS_ADMIN in the TARGET ns (walk-up); entering keeps the
//      caller's caps (no grant beyond what the caller had).
//  R20 setuid-family inside a ns: the argument is an id IN the
//      caller's ns -> translated to a kuid (unmapped -> EINVAL);
//      a successful euid change recomputes effective caps from
//      permitted (euid 0 in own ns -> effective = permitted, else
//      effective = 0). exec recomputes both sets from euid-in-own-ns
//      (0 -> full, else empty) — collapsed file-caps model.
// Compile: gcc -O2 -Wall -o userns-oracle userns-oracle.c
// Run: ./userns-oracle ; exit code = failures.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <linux/capability.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

static int read_all(const char *path, char *buf, size_t n) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t r = fread(buf, 1, n - 1, f);
    buf[r] = 0;
    fclose(f);
    return (int)r;
}

static int write_all(const char *path, const char *data, int *oerrno) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { if (oerrno) *oerrno = errno; return -1; }
    ssize_t w = write(fd, data, strlen(data));
    int e = errno;
    close(fd);
    if (w < 0) { if (oerrno) *oerrno = e; return -1; }
    return (int)w;
}

static void show(const char *label, const char *path) {
    char b[256];
    int n = read_all(path, b, sizeof b);
    printf("%s: [%s] (len=%d)\n", label, n >= 0 ? b : "(unreadable)", n);
}

static int clone_fn(void *arg) {
    (void)arg;
    _exit(geteuid() == 65534 ? 0 : 1);
    return 0;
}

// The probe child (nobody) unshares, then rendezvous with the parent
// over pipes: parent writes the maps, child verifies from inside.
static void probe(int to_parent, int from_parent) {
    char buf[256];
    int e;
    printf("probe as uid=%d gid=%d\n", (int)getuid(), (int)getgid());

    // R1+R2: unshare unprivileged; fresh ns reads overflow/empty.
    int r = unshare(CLONE_NEWUSER);
    printf("unshare(CLONE_NEWUSER) = %d errno=%d\n", r, r ? errno : 0);
    check(r == 0);
    printf("fresh ns: uid=%d euid=%d gid=%d egid=%d\n",
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid());
    check(geteuid() == 65534 && getuid() == 65534);
    check(getegid() == 65534 && getgid() == 65534);
    show("fresh uid_map", "/proc/self/uid_map");
    check(read_all("/proc/self/uid_map", buf, sizeof buf) == 0);
    show("fresh gid_map", "/proc/self/gid_map");
    check(read_all("/proc/self/gid_map", buf, sizeof buf) == 0);
    show("fresh setgroups", "/proc/self/setgroups");
    check(read_all("/proc/self/setgroups", buf, sizeof buf) > 0
          && strcmp(buf, "allow\n") == 0);

    // R3: no caps before the map.
    {
        struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
        struct __user_cap_data_struct d[2];
        int cr = syscall(SYS_capget, &h, d);
        printf("capget pre-map = %d eff=%08x:%08x prm=%08x:%08x\n", cr,
               cr ? 0 : d[1].effective, cr ? 0 : d[0].effective,
               cr ? 0 : d[1].permitted, cr ? 0 : d[0].permitted);
        check(cr == 0 && d[0].effective == 0 && d[1].effective == 0);
        check(d[0].permitted == 0 && d[1].permitted == 0);
    }

    // R4: self-write -> EPERM.
    int w = write_all("/proc/self/uid_map", "0 65534 1", &e);
    printf("self-write uid_map: w=%d errno=%d (expect EPERM)\n", w, w < 0 ? e : 0);
    check(w < 0 && e == EPERM);

    // R13: open of own ns/user from inside the unmapped ns -> EACCES.
    int nfd = open("/proc/self/ns/user", O_RDONLY);
    printf("open /proc/self/ns/user from inside: fd=%d errno=%d (expect EACCES)\n",
           nfd, nfd < 0 ? errno : 0);
    check(nfd < 0 && errno == EACCES);
    if (nfd >= 0) close(nfd);

    // Tell the parent to write uid_map, then verify from inside.
    (void)!write(to_parent, "U", 1);
    char go;
    if (read(from_parent, &go, 1) != 1) _exit(90);
    printf("after parent uid_map: uid=%d euid=%d\n", (int)getuid(), (int)geteuid());
    check(geteuid() == 0);
    show("uid_map now", "/proc/self/uid_map");
    check(read_all("/proc/self/uid_map", buf, sizeof buf) > 0
          && strcmp(buf, "         0      65534          1\n") == 0);

    // R6/R7 path: parent does gid_map dance; verify egid + setgroups.
    (void)!write(to_parent, "G", 1);
    if (read(from_parent, &go, 1) != 1) _exit(90);
    printf("after parent gid_map: gid=%d egid=%d\n", (int)getgid(), (int)getegid());
    check(getegid() == 0);
    show("gid_map now", "/proc/self/gid_map");
    check(read_all("/proc/self/gid_map", buf, sizeof buf) > 0
          && strcmp(buf, "         0      65534          1\n") == 0);
    show("setgroups now", "/proc/self/setgroups");
    check(read_all("/proc/self/setgroups", buf, sizeof buf) > 0
          && strcmp(buf, "deny\n") == 0);
    {
        gid_t g = 0;
        int sr = setgroups(1, &g);
        printf("setgroups(1) after gid_map: rc=%d errno=%d (expect EPERM)\n",
               sr, sr ? errno : 0);
        check(sr < 0 && errno == EPERM);
    }

    // R8+R9: caps are inherited creds (see header note): the
    // nobody-parent's child keeps eff=prm=0 even as euid 0 in its
    // ns, while /proc status (host behavior) shows CapEff full.
    {
        struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
        struct __user_cap_data_struct d[2];
        int cr = syscall(SYS_capget, &h, d);
        printf("capget post-map = %d eff=%08x:%08x prm=%08x:%08x inh=%08x:%08x\n", cr,
               cr ? 0 : d[1].effective, cr ? 0 : d[0].effective,
               cr ? 0 : d[1].permitted, cr ? 0 : d[0].permitted,
               cr ? 0 : d[1].inheritable, cr ? 0 : d[0].inheritable);
        check(cr == 0 && d[0].effective == 0 && d[1].effective == 0);
        check(d[0].permitted == 0 && d[1].permitted == 0);
        check(d[0].inheritable == 0 && d[1].inheritable == 0);
    }
    {
        // ...but the same child cannot exercise CAP_SYS_ADMIN in
        // its own ns: caps follow capget, not status.
        int r1 = syscall(SYS_sethostname, "nstest", 6);
        printf("sethostname in own ns: r=%d errno=%d (expect EPERM, caps are 0)\n",
               r1, r1 ? errno : 0);
        check(r1 < 0 && errno == EPERM);
        int r2 = unshare(CLONE_NEWUTS);
        printf("unshare(NEWUTS) in own ns: r=%d errno=%d (expect EPERM)\n",
               r2, r2 ? errno : 0);
        check(r2 < 0 && errno == EPERM);
    }
    {
        char st[2048];
        check(read_all("/proc/self/status", st, sizeof st) > 0);
        check(strstr(st, "Uid:\t0\t0\t0\t0\n") != NULL);
        check(strstr(st, "Gid:\t0\t0\t0\t0\n") != NULL);
        check(strstr(st, "CapBnd:\t000001ffffffffff\n") != NULL);
        check(strstr(st, "CapEff:\t000001ffffffffff\n") != NULL);
        printf("status Uid/Gid/Cap lines: ok\n");
    }

    // R11: inner-0 is not root outside.
    {
        int fd = open("/tmp/userns-oracle-secret.txt", O_RDONLY);
        printf("open parent 0600 secret as inner-0: fd=%d errno=%d (expect EACCES)\n",
               fd, fd < 0 ? errno : 0);
        check(fd < 0 && errno == EACCES);
        if (fd >= 0) close(fd);
    }

    // R12a: nested unshare from the MAPPED ns -> OK, grandchild
    // starts unmapped; nested clone from the unmapped grandchild -> EPERM.
    {
        pid_t g = fork();
        check(g >= 0);
        if (g == 0) {
            int cf = 0;
            if (unshare(CLONE_NEWUSER) != 0) cf++;
            else if (geteuid() != 65534) cf++;
            else {
                static char st2[65536];
                pid_t cc = clone(clone_fn, st2 + sizeof st2,
                                 CLONE_NEWUSER | SIGCHLD, NULL);
                if (cc >= 0) cf++;                    // must fail
                else if (errno != EPERM) cf++;
                int r2 = unshare(CLONE_NEWUSER);
                if (r2 == 0) cf++;                    // must fail
                else if (errno != EPERM) cf++;
            }
            _exit(cf);
        }
        int wst;
        check(waitpid(g, &wst, 0) == g);
        check(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        printf("nested unshare/clone rules: %s\n",
               (WIFEXITED(wst) && WEXITSTATUS(wst) == 0) ? "PASS" : "FAIL");
    }

    // R12b: clone(CLONE_NEWUSER) from the mapped ns -> child unmapped.
    {
        static char st3[65536];
        pid_t cc = clone(clone_fn, st3 + sizeof st3, CLONE_NEWUSER | SIGCHLD, NULL);
        printf("clone(CLONE_NEWUSER) from mapped ns: pid=%d errno=%d\n",
               (int)cc, cc < 0 ? errno : 0);
        check(cc > 0);
        if (cc > 0) {
            int wst;
            check(waitpid(cc, &wst, 0) == cc);
            check(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        }
    }

    printf("userns-oracle (probe): %d failures, done\n", fails);
    _exit(fails);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    // Secret file owned by the invoking (root) uid, mode 0600.
    int fd = open("/tmp/userns-oracle-secret.txt", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { perror("secret file"); return 1; }
    (void)!write(fd, "s3cr3t", 6);
    close(fd);

    int to_parent[2], from_parent[2];
    pipe(to_parent);
    pipe(from_parent);
    pid_t c = fork();
    if (c < 0) { perror("fork"); return 1; }
    if (c == 0) {
        close(to_parent[0]);
        close(from_parent[1]);
        if (setgroups(0, NULL) != 0) _exit(99);
        if (setgid(65534) != 0) _exit(99);
        if (setuid(65534) != 0) _exit(99);
        // setuid cleared dumpable (=> own /proc files EACCES, and the
        // parent can't open the child's /proc either); restore it so
        // the map-write/open probes exercise the namespace rules,
        // not the dumpable gate.
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) _exit(99);
        probe(to_parent[1], from_parent[0]);
    }
    close(to_parent[1]);
    close(from_parent[0]);
    // The parent drops to nobody too: the map writes must exercise
    // the UNPRIVILEGED rules (root would bypass the setgroups-deny
    // gate via CAP_SETGID in the parent ns).
    if (setgroups(0, NULL) != 0) { perror("parent setgroups"); return 1; }
    if (setgid(65534) != 0) { perror("parent setgid"); return 1; }
    if (setuid(65534) != 0) { perror("parent setuid"); return 1; }

    char sig;
    // --- "U": write the child's uid_map, then test double-write ---
    if (read(to_parent[0], &sig, 1) != 1 || sig != 'U') { printf("parent: bad U rendezvous\n"); return 1; }
    char path[80], map[64];
    int e;
    snprintf(path, sizeof path, "/proc/%d/uid_map", c);
    snprintf(map, sizeof map, "0 %d 1", 65534);
    int w = write_all(path, map, &e);
    printf("parent uid_map '%s': w=%d errno=%d (expect ok)\n", map, w, w < 0 ? e : 0);
    check(w >= 0);
    w = write_all(path, map, &e);
    printf("parent 2nd uid_map write: w=%d errno=%d (expect EPERM)\n", w, w < 0 ? e : 0);
    check(w < 0 && e == EPERM);
    (void)!write(from_parent[1], "u", 1);

    // --- "G": gid_map w/o deny -> EPERM; setgroups deny; gid_map -> OK ---
    if (read(to_parent[0], &sig, 1) != 1 || sig != 'G') { printf("parent: bad G rendezvous\n"); return 1; }
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    snprintf(map, sizeof map, "0 %d 1", 65534);
    w = write_all(path, map, &e);
    printf("parent gid_map w/o deny: w=%d errno=%d (expect EPERM)\n", w, w < 0 ? e : 0);
    check(w < 0 && e == EPERM);
    snprintf(path, sizeof path, "/proc/%d/setgroups", c);
    w = write_all(path, "deny", &e);
    printf("parent setgroups deny: w=%d errno=%d (expect ok)\n", w, w < 0 ? e : 0);
    check(w >= 0);
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    w = write_all(path, map, &e);
    printf("parent gid_map after deny: w=%d errno=%d (expect ok)\n", w, w < 0 ? e : 0);
    check(w >= 0);
    (void)!write(from_parent[1], "g", 1);

    // --- R10: ns ioctls on the child's ns (from the parent ns) ---
    snprintf(path, sizeof path, "/proc/%d/ns/user", c);
    int nfd = open(path, O_RDONLY);
    printf("parent open child ns/user: fd=%d errno=%d\n", nfd, nfd < 0 ? errno : 0);
    check(nfd >= 0);
    if (nfd >= 0) {
        errno = 0;
        long r = ioctl(nfd, 0xb703);
        printf("NS_GET_NSTYPE(0xb703): r=%ld (0x%lx) errno=%d (expect 0x10000000)\n", r, r, errno);
        check(r == 0x10000000L);
        errno = 0;
        long pfd = ioctl(nfd, 0xb701);
        printf("NS_GET_USERNS(0xb701): r=%ld errno=%d (expect fd)\n", pfd, errno);
        check(pfd >= 0);
        if (pfd >= 0) {
            errno = 0;
            long t = ioctl((int)pfd, 0xb703);
            printf("  parent-ns NSTYPE: %ld (0x%lx) (expect 0x10000000)\n", t, t);
            check(t == 0x10000000L);
            close((int)pfd);
        }
        errno = 0;
        long par = ioctl(nfd, 0xb702);
        printf("NS_GET_PARENT(0xb702): r=%ld errno=%d (expect fd)\n", par, errno);
        check(par >= 0);
        if (par >= 0) close((int)par);
        unsigned int owner = 0xdeadbeef;
        errno = 0;
        long orc = ioctl(nfd, 0xb704, &owner);
        printf("NS_GET_OWNER_UID(0xb704,&u): r=%ld owner=%u errno=%d (expect 65534)\n",
               orc, owner, errno);
        check(orc == 0 && owner == 65534);
        close(nfd);
    }

    int wst;
    if (waitpid(c, &wst, 0) != c) { perror("waitpid"); return 1; }
    unlink("/tmp/userns-oracle-secret.txt");
    if (WIFEXITED(wst)) {
        printf("parent: probe child exit=%d; parent fails=%d\n", WEXITSTATUS(wst), fails);
        return WEXITSTATUS(wst) ? WEXITSTATUS(wst) : fails;
    }
    printf("parent: probe child died by signal\n");
    return 1;
}
