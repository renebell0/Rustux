// utstest — UTS namespace (CLONE_NEWUTS) proof.
// Parent unshares into a private ns, sets "base"; proves:
//  1. fork child WITHOUT unshare sees "base" and its sethostname is
//     visible in the parent after exit (shared table proof)
//  2. fork child WITH xunshare(CLONE_NEWUTS) is isolated: its rename
//     never reaches the parent
//  3. clone(CLONE_NEWUTS|SIGCHLD) path: child starts with a COPY
//     (sees parent's current name) but renames don't propagate back
//  4. root ns unpolluted: a fresh fork before any unshare still sees
//     the boot hostname
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/syscall.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails = 0;
#define check(c) do { if (!(c)) { \
    printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

#define CLONE_NEWUTS 0x04000000
static int xunshare(int f) { return syscall(272, f); }
static long xclone(long f) { return syscall(56, f, 0, 0, 0, 0); }

static void nodename(char *out) {
    struct utsname u;
    uname(&u);
    strcpy(out, u.nodename);
}

static int waitkid(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) < 0) return -1;
    return st;
}

int main(void) {
    char here[65], boot[65];
    nodename(boot);

    // proof 4 first: a fresh child of the root ns sees the boot name
    pid_t p0 = fork();
    if (p0 == 0) {
        char n[65]; nodename(n);
        _exit(strcmp(n, boot) == 0 ? 0 : 1);
    }
    check(waitkid(p0) == 0);
    printf("utstest: root-ns fork shares boot hostname '%s'\n", boot);

    // parent enters its own namespace — root ns stays unpolluted
    check(xunshare(CLONE_NEWUTS) == 0);
    check(sethostname("base", 4) == 0);
    nodename(here);
    check(strcmp(here, "base") == 0);

    // proof 1: fork shares — child rename visible in parent
    pid_t p1 = fork();
    if (p1 == 0) {
        char n[65]; nodename(n);
        if (strcmp(n, "base") != 0) _exit(2);   // must see parent's ns
        if (sethostname("mut", 3) != 0) _exit(3);
        _exit(0);
    }
    check(waitkid(p1) == 0);
    nodename(here);
    check(strcmp(here, "mut") == 0);   // shared table: child's write landed
    printf("utstest: fork-share proof — child rename visible in parent\n");

    // proof 2: unshare isolates
    pid_t p2 = fork();
    if (p2 == 0) {
        if (xunshare(CLONE_NEWUTS) != 0) _exit(4);
        char n[65]; nodename(n);
        if (strcmp(n, "mut") != 0) _exit(5);   // copy starts with parent's names
        if (sethostname("iso", 3) != 0) _exit(6);
        nodename(n);
        _exit(strcmp(n, "iso") == 0 ? 0 : 7);
    }
    check(waitkid(p2) == 0);
    nodename(here);
    check(strcmp(here, "mut") == 0);   // unaffected by the isolated child
    printf("utstest: unshare isolation proof — parent unaffected\n");

    // proof 3: clone(CLONE_NEWUTS|SIGCHLD) — copy-then-isolate
    pid_t p3 = xclone(CLONE_NEWUTS | 17 /*SIGCHLD*/);
    if (p3 == 0) {
        char n[65]; nodename(n);
        if (strcmp(n, "mut") != 0) _exit(8);   // copied, not empty
        if (sethostname("cloned", 6) != 0) _exit(9);
        _exit(0);
    }
    check(p3 > 0);
    check(waitkid(p3) == 0);
    nodename(here);
    check(strcmp(here, "mut") == 0);
    printf("utstest: clone(CLONE_NEWUTS) proof — copied then isolated\n");

    // domainname travels with the same table
    check(setdomainname("dom", 3) == 0);
    struct utsname u;
    uname(&u);
    check(strcmp(u.domainname, "dom") == 0);
    pid_t p4 = fork();
    if (p4 == 0) {
        struct utsname v; uname(&v);
        _exit(strcmp(v.domainname, "dom") == 0 ? 0 : 10);
    }
    check(waitkid(p4) == 0);

    printf("utstest: %d failures, done\n", fails);
    return fails;
}
