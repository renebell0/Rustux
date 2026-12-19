// ephemtest — ephemeral allocation spreads across the range instead
// of reusing the lowest free port: 12 sequential connect/close cycles
// against a loopback listener, client ports via getsockname must be
// pairwise distinct (pre-cursor-fix every cycle reused 49152, the
// immediate-4-tuple-reuse collision behind the apt mass-timeout).
// Exit = failures.
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

#define CYCLES 12

int main(void) {
    int li = socket(AF_INET, SOCK_STREAM, 0);
    if (li < 0) { printf("FAIL: listener socket errno=%d\n", errno); return 1; }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = 0;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(li, (struct sockaddr*)&sa, sizeof sa) != 0) {
        printf("FAIL: bind errno=%d\n", errno);
        return 1;
    }
    if (listen(li, 4) != 0) {
        printf("FAIL: listen errno=%d\n", errno);
        return 1;
    }
    socklen_t sl = sizeof sa;
    if (getsockname(li, (struct sockaddr*)&sa, &sl) != 0) {
        printf("FAIL: listener getsockname errno=%d\n", errno);
        return 1;
    }
    int lport = ntohs(sa.sin_port);

    int ports[CYCLES];
    for (int i = 0; i < CYCLES; i++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0) { printf("FAIL: socket errno=%d\n", errno); return 1; }
        struct sockaddr_in dst = {0};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(lport);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(c, (struct sockaddr*)&dst, sizeof dst) != 0) {
            printf("FAIL: connect cycle %d errno=%d\n", i, errno);
            return 1;
        }
        struct sockaddr_in mine = {0};
        socklen_t ml = sizeof mine;
        if (getsockname(c, (struct sockaddr*)&mine, &ml) != 0) {
            printf("FAIL: getsockname cycle %d errno=%d\n", i, errno);
            return 1;
        }
        ports[i] = ntohs(mine.sin_port);
        int a = accept(li, NULL, NULL);
        if (a >= 0) close(a);
        close(c);
    }
    printf("ephemeral ports:");
    for (int i = 0; i < CYCLES; i++) printf(" %d", ports[i]);
    printf("\n");
    int distinct = 1;
    for (int i = 0; i < CYCLES; i++)
        for (int j = i + 1; j < CYCLES; j++)
            if (ports[i] == ports[j]) distinct = 0;
    check(distinct, "12 sequential connect/close cycles use distinct ephemeral ports");
    int inrange = 1;
    for (int i = 0; i < CYCLES; i++)
        if (ports[i] < 1024) inrange = 0;
    check(inrange, "all ephemeral ports outside the privileged range");
    close(li);
    printf("ephemtest done fails=%d\n", fails);
    return fails;
}
