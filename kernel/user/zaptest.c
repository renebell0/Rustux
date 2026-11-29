// zaptest: exit_group must zap sibling threads. A detached worker
// parked in a cond-wait futex must not outlive its thread group —
// before exit_group gained group semantics it survived forever,
// wedging the whole boot (the dpkg-deb/liblzma wedge).
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[96];
    snprintf(buf, sizeof(buf), "zaptest: %-40s %s\n",
             what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile long worker_tid;

static void *worker(void *arg) {
    (void)arg;
    worker_tid = (long)gettid();
    pthread_mutex_lock(&mtx);
    while (1)
        pthread_cond_wait(&cond, &mtx); /* parks in a futex forever */
    return NULL;
}

int main(void) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        say("zaptest: pipe failed\n");
        return 1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        pthread_t th;
        if (pthread_create(&th, NULL, worker, NULL) != 0)
            _exit(2);
        pthread_detach(th);
        for (int i = 0; i < 1000 && worker_tid == 0; i++)
            usleep(1000);
        long tid = worker_tid;
        if (write(pipefd[1], &tid, sizeof tid) < 0) { /* ignore */ }
        _exit(0); /* exit_group: the detached worker must die too */
    }
    close(pipefd[1]);
    long tid = 0;
    ssize_t n = read(pipefd[0], &tid, sizeof tid);
    close(pipefd[0]);
    check(n == (ssize_t)sizeof tid && tid > 0, "child reports worker tid");
    int st = 0;
    check(waitpid(pid, &st, 0) == pid && WIFEXITED(st),
          "child with live detached worker reaps");
    /* The worker dies asynchronously — give the zap a few ticks. */
    int alive = 0;
    for (int i = 0; i < 200; i++) {
        errno = 0;
        long r = kill((pid_t)tid, 0);
        if (r != 0 && errno == ESRCH) { alive = 0; break; }
        if (r == 0) alive = 1;
        usleep(5000);
    }
    check(!alive, "detached futex-parked worker zapped");

    /* Control: a joined worker must not linger either. */
    pid_t pid2 = fork();
    if (pid2 == 0) {
        worker_tid = 0;
        pthread_t th;
        if (pthread_create(&th, NULL, worker, NULL) != 0)
            _exit(2);
        pthread_detach(th);
        for (int i = 0; i < 1000 && worker_tid == 0; i++)
            usleep(1000);
        _exit(0);
    }
    int st2 = 0;
    waitpid(pid2, &st2, 0);
    check(WIFEXITED(st2) && WEXITSTATUS(st2) == 0,
          "second group exit clean");

    char buf[64];
    snprintf(buf, sizeof buf, "zaptest: %d failures, done\n", fails);
    say(buf);
    return fails;
}
