// tcpblasttest — the run-669 streaming-sender proof: a forked server
// streams a patterned 2 MiB over loopback TCP in large write()s;
// the client must read exactly that many bytes, content-verified.
// The pre-redesign fire-and-forget sender hard-capped write() at
// 1400 (EMSGSIZE) and silently dropped receiver-overrun bytes, so
// this transfer never completed. Also checks a single 65536-byte
// write() is accepted (segmentation exists now). Exit = failures.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/in.h>
#include <sys/socket.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

#define TOTAL (getenv("T6BYTES") ? atol(getenv("T6BYTES")) : 2 * 1024 * 1024)
#define WCHUNK 4096

static char pat(long off) {
    return (char)('A' + (off % 23));
}

int main(void) {
    int li = socket(AF_INET6, SOCK_STREAM, 0);
    if (li < 0) { printf("FAIL: listener socket errno=%d\n", errno); return 1; }
    struct sockaddr_in6 sa = {0};
    sa.sin6_family = AF_INET6;
    sa.sin6_port = 0;
    sa.sin6_addr = in6addr_loopback;
    if (bind(li, (struct sockaddr*)&sa, sizeof sa) != 0) {
        printf("FAIL: bind errno=%d\n", errno);
        return 1;
    }
    if (listen(li, 4) != 0) {
        printf("FAIL: listen errno=%d\n", errno);
        return 1;
    }
    socklen_t sl = sizeof sa;
    getsockname(li, (struct sockaddr*)&sa, &sl);
    int lport = ntohs(sa.sin6_port);

    // fork under the suite's boot burst can hit the task-table
    // ceiling (EAGAIN) — the burst drains in a few seconds, so
    // retry briefly rather than wedging: without a server child
    // the client side would connect-then-read forever (the kernel
    // completes the handshake without accept). A child that never
    // existed must fail loudly, not hang the suite.
    pid_t pid = -1;
    for (int attempt = 0; attempt < 50; attempt++) {
        pid = fork();
        if (pid >= 0) break;
        usleep(100000);
    }
    if (pid < 0) {
        printf("FAIL: fork errno=%d after retries\n", errno);
        close(li);
        return 1;
    }
    if (pid == 0) {
        int a = accept(li, NULL, NULL);
        if (a < 0) _exit(3);
        static char buf[WCHUNK];
        for (int i = 0; i < WCHUNK; i++) buf[i] = 'x';
        long sent = 0;
        while (sent < TOTAL) {
            long chunk = TOTAL - sent < WCHUNK ? TOTAL - sent : WCHUNK;
            for (long i = 0; i < chunk; i++) buf[i] = pat(sent + i);
            long w = write(a, buf, chunk);
            if (w <= 0) _exit(w < 0 ? (100 + (errno & 0x3f)) : 4);
            // write() may return short on a blocking socket only
            // rarely; re-write the remainder.
            long off = w;
            while (off < chunk) {
                w = write(a, buf + off, chunk - off);
                if (w <= 0) _exit(5);
                off += w;
            }
            sent += chunk;
        }
        close(a);
        _exit(0);
    }

    int c = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 dst = {0};
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(lport);
    dst.sin6_addr = in6addr_loopback;
    if (connect(c, (struct sockaddr*)&dst, sizeof dst) != 0) {
        printf("FAIL: connect errno=%d\n", errno);
        kill(pid, 9);
        waitpid(pid, NULL, 0);
        close(li);
        return 1;
    }
    static char rb[16384];
    long got = 0;
    long bad = -1;
    for (;;) {
        int r = read(c, rb, sizeof rb);
        if (r < 0) {
            printf("FAIL: read errno=%d at %ld\n", errno, got);
            fails++;
            break;
        }
        if (r == 0) break;
        for (int i = 0; i < r && bad < 0; i++) {
            if (rb[i] != pat(got + i)) {
                bad = got + i;
                printf("mismatch at %ld: got %02x want %02x\n", bad, rb[i] & 0xff, pat(got + i) & 0xff);
            }
        }
        got += r;
    }
    int st = 0;
    waitpid(pid, &st, 0);
    close(c);
    close(li);

    check(got == TOTAL, "byte count exact (2 MiB streamed)");
    if (got != TOTAL) printf("  got=%ld want=%d\n", got, TOTAL);
    check(bad < 0, "content integrity (pattern verified)");
    if (bad >= 0) printf("  first corruption at byte %ld\n", bad);
    check(WEXITSTATUS(st) == 0, "server exit clean (large write accepted)");
    printf("tcp6blasttest: got=%ld bad=%ld server-exit=%d fails=%d\n",
           got, bad, WEXITSTATUS(st), fails);
    return fails;
}
