// zaptest: exit_group must zap sibling threads. A detached worker
// parked in a cond-wait futex must not outlive its thread group —
// before exit_group gained group semantics it survived forever,
// wedging the whole boot (the dpkg-deb/liblzma wedge).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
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

struct exec_nl_arg {
    int pipe_w;
    long expect_pid;
};

static void *nonleader_exec_worker(void *arg) {
    struct exec_nl_arg *a = (struct exec_nl_arg *)arg;
    long my_tid = (long)gettid();
    if (write(a->pipe_w, &my_tid, sizeof my_tid) < 0) {}
    close(a->pipe_w);
    char pbuf[32];
    snprintf(pbuf, sizeof pbuf, "%ld", a->expect_pid);
    execl("/zaptest", "zaptest", "--exec-target", pbuf, NULL);
    _exit(99);
}

static int cf_exec_fn(void *arg) {
    (void)arg;
    execl("/zaptest", "zaptest", "--exec-target", "0", NULL);
    _exit(98);
}

int main(int argc, char **argv) {
    if (argc > 2 && strcmp(argv[1], "--exec-target") == 0) {
        long want = atol(argv[2]);
        /* Post-exec de_thread invariants: tid == pid, and if want != 0,
           pid matches the original thread-group leader's pid. */
        if ((long)gettid() != (long)getpid())
            return 81;
        if (want != 0 && (long)getpid() != want)
            return 82;
        return 37;
    }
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

    /* 3. Leader execve() zaps detached futex-parked sibling thread. */
    int ep1[2];
    if (pipe(ep1) == 0) {
        pid_t pid3 = fork();
        if (pid3 == 0) {
            close(ep1[0]);
            worker_tid = 0;
            pthread_t th;
            if (pthread_create(&th, NULL, worker, NULL) != 0)
                _exit(2);
            pthread_detach(th);
            for (int i = 0; i < 1000 && worker_tid == 0; i++)
                usleep(1000);
            long tid3 = worker_tid;
            if (write(ep1[1], &tid3, sizeof tid3) < 0) {}
            close(ep1[1]);
            char pbuf[32];
            snprintf(pbuf, sizeof pbuf, "%ld", (long)getpid());
            execl("/zaptest", "zaptest", "--exec-target", pbuf, NULL);
            _exit(97);
        }
        close(ep1[1]);
        long tid3 = 0;
        ssize_t n3 = read(ep1[0], &tid3, sizeof tid3);
        close(ep1[0]);
        int st3 = 0;
        waitpid(pid3, &st3, 0);
        check(n3 == (ssize_t)sizeof tid3 && tid3 > 0 &&
              WIFEXITED(st3) && WEXITSTATUS(st3) == 37,
              "leader execve runs new image cleanly");
        int w_alive = 1;
        for (int i = 0; i < 200; i++) {
            errno = 0;
            if (kill((pid_t)tid3, 0) != 0 && errno == ESRCH) { w_alive = 0; break; }
            usleep(5000);
        }
        check(!w_alive, "leader execve zaps detached worker");
    }

    /* 4. Non-leader worker thread execve(): adopts leader pid (tid==pid),
          zaps parked old leader without premature SIGKILL waitpid wake,
          and parent waitpid(pid4) collects exit(37) of the exec'd image. */
    int ep2[2];
    if (pipe(ep2) == 0) {
        pid_t pid4 = fork();
        if (pid4 == 0) {
            close(ep2[0]);
            struct exec_nl_arg a = { ep2[1], (long)getpid() };
            pthread_t th;
            if (pthread_create(&th, NULL, nonleader_exec_worker, &a) != 0)
                _exit(2);
            pthread_detach(th);
            pthread_mutex_lock(&mtx);
            while (1)
                pthread_cond_wait(&cond, &mtx); /* leader parks until zapped */
        }
        close(ep2[1]);
        long nl_tid = 0;
        ssize_t n4 = read(ep2[0], &nl_tid, sizeof nl_tid);
        close(ep2[0]);
        int st4 = 0;
        pid_t w4 = waitpid(pid4, &st4, 0);
        check(n4 == (ssize_t)sizeof nl_tid && nl_tid != (long)pid4,
              "non-leader worker had distinct tid");
        check(w4 == pid4 && WIFEXITED(st4) && WEXITSTATUS(st4) == 37,
              "non-leader execve adopts leader pid + waitpid(37)");
    }

    /* 5. CLONE_FILES process calling execve() unshares files_struct BEFORE
          closing O_CLOEXEC fds so the parent's O_CLOEXEC fd stays open. */
    int cfp[2];
    if (pipe2(cfp, O_CLOEXEC) == 0) {
        void *stk = malloc(65536);
        if (stk) {
            pid_t cpid = -1;
            for (int t = 0; t < 100; t++) {
                errno = 0;
                cpid = clone(cf_exec_fn, (char *)stk + 65536,
                             CLONE_FILES | SIGCHLD, NULL);
                if (cpid >= 0 || errno != EAGAIN) break;
                usleep(20000);
            }
            int cst = 0;
            if (cpid > 0)
                waitpid(cpid, &cst, 0);
            char ch = 'Q', rd = 0;
            check(cpid > 0 && WIFEXITED(cst) && WEXITSTATUS(cst) == 37 &&
                  write(cfp[1], &ch, 1) == 1 && read(cfp[0], &rd, 1) == 1 && rd == 'Q',
                  "execve unshares CLONE_FILES before O_CLOEXEC sweep");
            free(stk);
        }
        close(cfp[0]);
        close(cfp[1]);
    }

    char buf[64];
    snprintf(buf, sizeof buf, "zaptest: %d failures, done\n", fails);
    say(buf);
    return fails;
}
