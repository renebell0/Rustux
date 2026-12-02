// fifotest: Linux fifo rendezvous semantics — nonblock write with no
// reader is ENXIO, nonblock read succeeds immediately, blocking opens
// pair reader/writer through the inode's shared ring, data flows both
// ways across multiple rounds, EOF when the writer closes, and a
// fully-closed fifo's next open pairs into a FRESH ring (stale data
// never leaks across generations). protected_fifos: a foreign fifo in
// a sticky world-writable dir denies write opens.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "fifotest: %-44s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

int main(void) {
    unlink("ffo"); unlink("ffo2");
    mkdir("ffosticky", 0777);
    chmod("ffosticky", 01777);

    /* nonblock write-open with no reader: ENXIO, the only
       fifo-specific errno */
    check(mknod("ffo", 010000 | 0666, 0) == 0, "mknod fifo");
    errno = 0;
    int fd = open("ffo", O_WRONLY | O_NONBLOCK);
    check(fd == -1 && errno == ENXIO, "nonblock write no reader ENXIO");

    /* nonblock read-open succeeds with no writer (POSIX) */
    fd = open("ffo", O_RDONLY | O_NONBLOCK);
    check(fd >= 0, "nonblock read no writer opens");
    if (fd >= 0) close(fd);

    /* blocking rendezvous: the writer child blocks until the reader
       arrives, then data flows and EOF lands on writer close */
    pid_t c = fork();
    if (c == 0) {
        int wf = open("ffo", O_WRONLY);   /* blocks for a reader */
        if (wf < 0) _exit(3);
        if (write(wf, "fifo-data", 9) != 9) _exit(4);
        close(wf);
        _exit(0);
    }
    /* give the child a moment to block inside its write-open, then
       satisfy the rendezvous */
    struct timespec ts = {0, 40000000};
    nanosleep(&ts, 0);
    int rf = open("ffo", O_RDONLY);
    check(rf >= 0, "blocking read open pairs");
    char rb[32];
    int got = rf >= 0 ? (int)read(rf, rb, sizeof rb) : -1;
    check(got == 9 && memcmp(rb, "fifo-data", 9) == 0,
          "data flows through the shared ring");
    int st = 0;
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "blocking write-open rendezvous completed");
    /* writer is gone — EOF */
    got = rf >= 0 ? (int)read(rf, rb, sizeof rb) : -1;
    check(got == 0, "EOF after writer close");
    if (rf >= 0) close(rf);

    /* reverse rendezvous: the READER child blocks until the writer
       arrives */
    c = fork();
    if (c == 0) {
        int rf2 = open("ffo", O_RDONLY);  /* blocks for a writer */
        if (rf2 < 0) _exit(3);
        char b2[16];
        int n = (int)read(rf2, b2, sizeof b2);
        _exit(n == 2 && memcmp(b2, "xy", 2) == 0 ? 0 : 5);
    }
    nanosleep(&ts, 0);
    int wf = open("ffo", O_WRONLY);
    check(wf >= 0, "blocking write open pairs with waiting reader");
    if (wf >= 0) { write(wf, "xy", 2); close(wf); }
    waitpid(c, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "blocking read-open rendezvous completed");

    /* generation isolation: drain every end, then a fresh pairing
       must not see the previous generation's bytes */
    c = fork();
    if (c == 0) {
        int wf3 = open("ffo", O_WRONLY);
        if (wf3 < 0) _exit(3);
        close(wf3);   /* no data written — writer came and went */
        _exit(0);
    }
    int rf3 = open("ffo", O_RDONLY);   /* pairs with the child */
    waitpid(c, &st, 0);
    /* writer gone: any read is EOF — critically NOT stale data */
    char gb[8];
    int gn = rf3 >= 0 ? (int)read(rf3, gb, sizeof gb) : -1;
    check(gn == 0, "fresh generation carries no stale bytes");
    if (rf3 >= 0) close(rf3);

    /* protected_fifos: root plants a fifo in a sticky world-writable
       dir; a non-root write open is EACCES even though the fifo is
       mode 0666 */
    check(mknod("ffosticky/planted", 010000 | 0666, 0) == 0,
          "planted fifo created");
    chmod("ffosticky/planted", 0666);
    /* the dir-owner==fifo-owner exemption is real Linux semantics
       (both root here would exempt) — chown the fifo to a third uid
       so the denial is the verdict under test */
    chown("ffosticky/planted", 1001, 1001);
    pid_t dc = fork();
    if (dc == 0) {
        if (setuid(1000) != 0) _exit(9);
        int bad = 0;
        errno = 0;
        int pf = open("ffosticky/planted", O_WRONLY | O_NONBLOCK);
        if (!(pf == -1 && errno == EACCES)) {
            if (pf >= 0) close(pf);
            printf("fifotest: protected_fifos write-open errno=%d\n", errno);
            bad++;
        }
        /* read opens are not the protected class — they answer the
           rendezvous verdict instead (ENXIO never applies to reads;
           nonblock succeeds) */
        pf = open("ffosticky/planted", O_RDONLY | O_NONBLOCK);
        if (pf < 0) bad++;
        if (pf >= 0) close(pf);
        _exit(bad);
    }
    waitpid(dc, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "protected_fifos sticky write-open gate");

    unlink("ffosticky/planted");
    rmdir("ffosticky");
    unlink("ffo");

    char buf[64];
    snprintf(buf, sizeof buf, "fifotest: %d failures, done\n", fails);
    say(buf);
    return fails;
}
