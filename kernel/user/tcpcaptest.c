// TCP connection-table capacity proof (run-686): the v4/v6 tables were
// fixed at 16 slots globally shared across namespaces, with 2 MiB of
// static per-slot stream rings — a real ENFILE ceiling under full-suite
// pressure. The rings are now vmap-allocated per active slot and the
// tables are widened to 64. This test holds MORE than the old 16-slot
// ceiling of concurrent endpoints in BOTH tables across four children,
// exchanges data over the v6 loopback pairs (exercising the vmap rings),
// then releases everything — the boot gate's frame accounting proves the
// rings came back.
//
// Per child: 5 plain AF_INET sockets (slots + rings, no connect needed —
// mint alone claims both) + one ::1 listener + two loopback connection
// pairs with a byte exchanged each way. Family total concurrent:
// 20 v4 slots, 16 v6 conn slots + 4 v6 listeners = 20 v6 slots — both
// beyond the old 16 ceiling.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s errno=%d\n", what, errno);
        fails++;
    } else {
        printf("tcpcaptest: ok: %s\n", what);
    }
}

static int child(int idx, int ready_w, int go_r) {
    int vf[5];
    for (int i = 0; i < 5; i++) {
        vf[i] = socket(AF_INET, SOCK_STREAM, 0);
        if (vf[i] < 0) { printf("FAIL: child%d v4 sock%d errno=%d\n", idx, i, errno); fails++; }
    }
    int li = socket(AF_INET6, SOCK_STREAM, 0);
    if (li < 0) { printf("FAIL: child%d v6 listener errno=%d\n", idx, errno); fails++; }
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(23100 + idx);
    sa.sin6_addr.s6_addr[15] = 1; // ::1
    if (li >= 0) {
        if (bind(li, (struct sockaddr *)&sa, sizeof sa) != 0) {
            // Fixed ports can collide with the rest of the suite —
            // fall back to an ephemeral binding rather than failing.
            sa.sin6_port = 0;
            if (bind(li, (struct sockaddr *)&sa, sizeof sa) != 0) { printf("FAIL: child%d bind errno=%d\n", idx, errno); fails++; }
        }
        if (listen(li, 4) != 0) { printf("FAIL: child%d listen errno=%d\n", idx, errno); fails++; }
        // Read back the real port so connects target whatever we
        // actually bound, fixed or ephemeral.
        struct sockaddr_in6 rb; socklen_t rl = sizeof rb;
        if (getsockname(li, (struct sockaddr *)&rb, &rl) == 0) sa.sin6_port = rb.sin6_port;
    }
    int pairs[2][2];
    for (int p = 0; p < 2; p++) {
        pairs[p][0] = pairs[p][1] = -1;
        int c = socket(AF_INET6, SOCK_STREAM, 0);
        if (c < 0) { printf("FAIL: child%d pair%d conn errno=%d\n", idx, p, errno); fails++; continue; }
        int cok = connect(c, (struct sockaddr *)&sa, sizeof sa) == 0;
        if (!cok) {
            printf("FAIL: child%d pair%d connect errno=%d\n", idx, p, errno); fails++;
        }
        // Bounded accept: a failed connect must not strand the test —
        // poll the listener with a 2s cap instead of blocking forever.
        int a = -1;
        if (cok) {
            a = accept(li, NULL, NULL);
            if (a < 0) {
                int fl = fcntl(li, F_GETFL, 0);
                fcntl(li, F_SETFL, fl | O_NONBLOCK);
                for (int w = 0; w < 40 && a < 0; w++) {
                    a = accept(li, NULL, NULL);
                    if (a < 0) usleep(50000);
                }
                fcntl(li, F_SETFL, fl);
            }
        }
        if (cok && a < 0) { printf("FAIL: child%d pair%d accept errno=%d\n", idx, p, errno); fails++; }
        pairs[p][0] = c; pairs[p][1] = a;
        if (c >= 0 && a >= 0) {
            char b = (char)('A' + idx * 2 + p), r = 0;
            if (write(c, &b, 1) != 1) { printf("FAIL: child%d pair%d write errno=%d\n", idx, p, errno); fails++; }
            if (read(a, &r, 1) != 1 || r != b) { printf("FAIL: child%d pair%d ring data\n", idx, p); fails++; }
            if (write(a, &b, 1) != 1) { printf("FAIL: child%d pair%d writeback errno=%d\n", idx, p, errno); fails++; }
            r = 0;
            if (read(c, &r, 1) != 1 || r != b) { printf("FAIL: child%d pair%d ring data back\n", idx, p); fails++; }
        }
    }
    // Signal readiness, then hold everything open until the parent
    // verifies the aggregate concurrency.
    char x = 'r';
    if (write(ready_w, &x, 1) != 1) { printf("FAIL: child%d ready write\n", idx); fails++; }
    if (read(go_r, &x, 1) != 1) { printf("FAIL: child%d go read\n", idx); fails++; }
    for (int i = 0; i < 5; i++) if (vf[i] >= 0) close(vf[i]);
    for (int p = 0; p < 2; p++) {
        if (pairs[p][0] >= 0) close(pairs[p][0]);
        if (pairs[p][1] >= 0) close(pairs[p][1]);
    }
    if (li >= 0) close(li);
    if (fails) printf("FAIL: child%d %d failures\n", idx, fails);
    return fails;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int ready[2], go[2];
    check(pipe(ready) == 0, "ready pipe");
    check(pipe(go) == 0, "go pipe");
    int kids = 0;
    for (int i = 0; i < 4; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            close(ready[0]); close(go[1]);
            _exit(child(i, ready[1], go[0]));
        }
        if (pid < 0) { printf("FAIL: fork%d errno=%d\n", i, errno); fails++; }
        else kids++;
    }
    close(ready[1]); close(go[0]);
    // Collect the four ready bytes — every child's endpoints are now
    // open simultaneously: 20 v4 slots + 20 v6 slots concurrent, both
    // past the old global 16-slot ceiling.
    char b;
    int got = 0;
    for (int i = 0; i < kids; i++) if (read(ready[0], &b, 1) == 1) got++;
    check(got == 4, "all four children concurrent past the old 16-slot ceiling");
    // Two more v4 sockets of our own while the children hold theirs —
    // 22 concurrent v4 endpoints would have ENFILEd 6 sockets ago on
    // the old table.
    int extra = socket(AF_INET, SOCK_STREAM, 0);
    check(extra >= 0, "parent v4 socket while children hold 20");
    if (extra >= 0) close(extra);
    char x = 'g';
    for (int i = 0; i < kids; i++) if (write(go[1], &x, 1) != 1) { printf("FAIL: go write\n"); fails++; }
    int st, childfails = 0, waited = 0;
    while (wait4(-1, &st, 0, 0) > 0) {
        waited++;
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) childfails++;
    }
    check(waited == kids, "all children reaped");
    check(childfails == 0, "all children exit clean");
    // Post-release reuse: a fresh pair must mint cleanly, proving the
    // ring release path left slots reusable.
    int li = socket(AF_INET6, SOCK_STREAM, 0);
    check(li >= 0, "post-release v6 listener");
    if (li >= 0) {
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = 0; // ephemeral — fixed ports can collide in-suite
        sa.sin6_addr.s6_addr[15] = 1;
        int bok = bind(li, (struct sockaddr *)&sa, sizeof sa) == 0;
        check(bok, "post-release bind");
        struct sockaddr_in6 rb; socklen_t rl = sizeof rb;
        if (bok && getsockname(li, (struct sockaddr *)&rb, &rl) == 0) sa.sin6_port = rb.sin6_port;
        int lok = listen(li, 1) == 0;
        check(lok, "post-release listen");
        int c = socket(AF_INET6, SOCK_STREAM, 0);
        check(c >= 0, "post-release connector");
        if (c >= 0) {
            int cok = bok && lok && connect(c, (struct sockaddr *)&sa, sizeof sa) == 0;
            check(cok, "post-release connect");
            // Accept only when a child can exist, and bound the wait —
            // a broken connect must never strand the whole suite.
            if (cok) {
                int a = accept(li, NULL, NULL);
                if (a < 0) {
                    int fl = fcntl(li, F_GETFL, 0);
                    fcntl(li, F_SETFL, fl | O_NONBLOCK);
                    for (int w = 0; w < 40 && a < 0; w++) {
                        a = accept(li, NULL, NULL);
                        if (a < 0) usleep(50000);
                    }
                    fcntl(li, F_SETFL, fl);
                }
                check(a >= 0, "post-release accept");
                if (a >= 0) close(a);
            }
            close(c);
        }
        close(li);
    }
    printf("tcpcaptest: %d failures, done\n", fails);
    return fails;
}
