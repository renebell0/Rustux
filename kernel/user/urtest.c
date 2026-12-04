// urtest — io_uring(425-427): setup params/flags/EINVAL ladder,
// the three fixed mmap offsets, SQE->CQE synchronous completions
// (NOP/READ/WRITE/bad-op), eventfd notification, PROBE +
// REGISTER_BUFFERS ENXIO, EBADF on a non-uring fd.
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/eventfd.h>
#include <sys/types.h>

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}

static long uring_setup(unsigned entries, void *params) {
    return syscall(425, entries, params, 0, 0, 0, 0);
}
static long uring_enter(int fd, unsigned to_submit, unsigned min,
                        unsigned flags) {
    return syscall(426, fd, to_submit, min, flags, 0, 0);
}
static long uring_register(int fd, unsigned op, void *arg, unsigned n) {
    return syscall(427, fd, op, arg, n, 0);
}

// io_uring_params (120B) — only the fields we read back.
struct u_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu,
             sq_thread_idle, features, wq_fd, resv[3];
    uint32_t sq_off[8];   // head,tail,mask,entries,flags,dropped,array,resv1
    uint64_t sq_resv2;
    uint32_t cq_off[6];   // head,tail,mask,entries,overflow,cqes
    uint64_t cq_resv[2];
};

struct sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, rw_flags;
    uint64_t user_data;
    uint16_t buf_index, personality;
    int32_t splice_fd_in;
    uint64_t __pad2[2];
};

static void put_sqe(void *sqes, uint32_t i, uint8_t op, int32_t fd,
                    uint64_t off, uint64_t addr, uint32_t len,
                    uint32_t rwf, uint64_t ud) {
    struct sqe *s = (struct sqe *)((char *)sqes + i * 64);
    memset(s, 0, 64);
    s->opcode = op;
    s->fd = fd;
    s->off = off;
    s->addr = addr;
    s->len = len;
    s->rw_flags = rwf;
    s->user_data = ud;
}

static uint32_t rd32(void *p) { return *(volatile uint32_t *)p; }
static void wr32(void *p, uint32_t v) { *(volatile uint32_t *)p = v; }

int main(void) {
    printf("urtest: begin\n");
    struct u_params p;

    // ---------- EINVAL ladder ----------
    memset(&p, 0, sizeof(p));
    check(uring_setup(0, &p) == -1 && errno == EINVAL, "setup: 0 -> EINVAL");
    check(uring_setup(7, &p) == -1 && errno == EINVAL, "setup: !pow2 -> EINVAL");
    check(uring_setup(4096, &p) == -1 && errno == EINVAL, "setup: >256 -> EINVAL");
    p.flags = 1; // IORING_SETUP_IOPOLL
    check(uring_setup(8, &p) == -1 && errno == EINVAL, "setup: flags -> EINVAL");
    check(uring_setup(8, (void *)0x1) == -1 && errno == EFAULT,
          "setup: bad params -> EFAULT");

    // ---------- setup + params ----------
    memset(&p, 0, sizeof(p));
    int fd = (int)uring_setup(8, &p);
    check(fd >= 0, "setup: fd minted");
    if (fd < 0) goto out;
    check(p.sq_entries == 8 && p.cq_entries == 16, "setup: counts");
    check(p.sq_off[0] == 0 && p.sq_off[1] == 4 && p.sq_off[6] == 32,
          "setup: sq offsets");
    check(p.cq_off[0] == 0 && p.cq_off[1] == 4 && p.cq_off[5] == 32,
          "setup: cq offsets");

    // ---------- mmap the three fixed offsets ----------
    void *sq = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    check(sq != MAP_FAILED, "mmap: sq ring");
    void *cq = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd,
                    0x8000000);
    check(cq != MAP_FAILED, "mmap: cq ring");
    void *sqes = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd,
                      0x10000000);
    check(sqes != MAP_FAILED, "mmap: sqes");
    check(mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0x4000)
              == MAP_FAILED && errno == ENODEV,
          "mmap: bad offset -> ENODEV");
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) {
        close(fd);
        goto out;
    }

    {
        // ---------- submit NOP + READ + NOP ----------
        int rfd = open("/motd.txt", O_RDONLY);
        check(rfd >= 0, "open motd");
        char buf[32];
        memset(buf, 0, sizeof(buf));
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        put_sqe(sqes, 0, 0, -1, 0, 0, 0, 0, 0xaaa);
        put_sqe(sqes, 1, 22, rfd, 0, (uint64_t)buf, 16, 0, 0xbbb);
        put_sqe(sqes, 2, 0, -1, 0, 0, 0, 0, 0xccc);
        arr[0] = 0; arr[1] = 1; arr[2] = 2;
        wr32((char *)sq + 4, 3); // sq.tail = 3

        long r = uring_enter(fd, 3, 0, 0);
        check(r == 3, "enter: submits 3");
        check(rd32((char *)sq + 0) == 3, "enter: sq head advanced");

        uint64_t ud; int32_t res;
        ud = *(uint64_t *)((char *)cq + 32);
        res = *(int32_t *)((char *)cq + 32 + 8);
        check(ud == 0xaaa && res == 0, "cqe0: NOP user_data+res");
        ud = *(uint64_t *)((char *)cq + 48);
        res = *(int32_t *)((char *)cq + 48 + 8);
        check(ud == 0xbbb && res == 16 && buf[0] == 'M',
              "cqe1: READ into buf, res=16");
        ud = *(uint64_t *)((char *)cq + 64);
        res = *(int32_t *)((char *)cq + 64 + 8);
        check(ud == 0xccc && res == 0, "cqe2: NOP");
        check(rd32((char *)cq + 4) == 3, "cq tail advanced");
        close(rfd);
    }

    // ---------- bad opcode completes EINVAL ----------
    {
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        put_sqe(sqes, 3, 99, -1, 0, 0, 0, 0, 0xddd);
        arr[3] = 3;
        wr32((char *)sq + 4, 4); // tail = 4 (head already 3)
        long r = uring_enter(fd, 1, 0, 0);
        check(r == 1, "enter: 1 more");
        uint32_t ct = rd32((char *)cq + 4);
        int32_t res = *(int32_t *)((char *)cq + 32 + 16 * (ct - 1) + 8);
        check(res == -EINVAL, "bad opcode -> cqe EINVAL");
    }

    // ---------- run-520 opcode batch ----------
    // SQ head==tail==4 here (3+1 consumed). Slots wrap at 8; CQ tail
    // is 4 and head stays 0 (never consumed) — read cqe slots by
    // (cq_tail_before + i) & 15.
    {
        int rfd2 = open("/motd.txt", O_RDONLY);
        check(rfd2 >= 0, "batchA: reopen motd");
        char path[] = "/motd.txt";
        // sqe indices 0..6 land in ring slots (4+i)&7
        static const int slot[7] = {4, 5, 6, 7, 0, 1, 2};
        put_sqe(sqes, 0, 7, -1, 0, 0, 0, 0, 0x700);   // POLL_REMOVE -> -ENOENT
        put_sqe(sqes, 1, 14, -1, 0, 0, 0, 0, 0x701);  // ASYNC_CANCEL -> -ENOENT
        put_sqe(sqes, 2, 8, rfd2, 0, 0, 0, 8, 0x702);  // SYNC_FILE_RANGE bad flags -> -EINVAL
        put_sqe(sqes, 3, 8, rfd2, 0, 0, 0, 0, 0x703);  // SYNC_FILE_RANGE ok -> 0
        put_sqe(sqes, 4, 18, -100, 0, (uint64_t)path, 0, 0, 0x704); // OPENAT -> fd
        put_sqe(sqes, 5, 17, rfd2, 0, 4096, 0, 0, 0x705); // FALLOCATE rdonly -> -EBADF
        put_sqe(sqes, 6, 45, 1, 2, 0, 0, 0, 0x706);    // SOCKET AF_UNIX/DGRAM -> fd
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 7; i++) arr[slot[i]] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 11); // sq tail 4 -> 11
        long r = uring_enter(fd, 7, 0, 0);
        check(r == 7, "batchA: enter 7");
        int32_t res[7];
        for (int i = 0; i < 7; i++)
            res[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(res[0] == -ENOENT, "POLL_REMOVE -> -ENOENT");
        check(res[1] == -ENOENT, "ASYNC_CANCEL -> -ENOENT");
        check(res[2] == -EINVAL, "SFR bad flags -> -EINVAL");
        check(res[3] == 0, "SFR ok -> 0");
        check(res[4] >= 0, "OPENAT motd -> fd");
        check(res[5] == -EBADF, "FALLOCATE rdonly -> -EBADF");
        check(res[6] >= 0, "SOCKET unix dgram -> fd");
        int ofd_ = res[4], sock = res[6];

        // batch B: CLOSE(openfd), BIND(sock), CLOSE(sock) — slots 3,4,5
        struct sockaddr_un_min { uint16_t fam; char path[108]; } sa;
        memset(&sa, 0, sizeof sa);
        sa.fam = 1;
        const char *pp = "/ur_bnd";
        for (int i = 0; pp[i]; i++) sa.path[i] = pp[i];
        put_sqe(sqes, 0, 19, ofd_, 0, 0, 0, 0, 0x710);       // CLOSE -> 0
        put_sqe(sqes, 1, 56, sock, sizeof(sa), (uint64_t)&sa, 0, 0, 0x711); // BIND -> 0
        put_sqe(sqes, 2, 19, sock, 0, 0, 0, 0, 0x712);       // CLOSE -> 0
        arr[3] = 0; arr[4] = 1; arr[5] = 2;
        ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 14); // sq tail 11 -> 14
        r = uring_enter(fd, 3, 0, 0);
        check(r == 3, "batchB: enter 3");
        int32_t rb[3];
        for (int i = 0; i < 3; i++)
            rb[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(rb[0] == 0, "CLOSE openfd -> 0");
        check(rb[1] == 0, "BIND unix dgram -> 0");
        check(rb[2] == 0, "CLOSE sock -> 0");
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume cqes
        close(rfd2);
        unlink("/ur_bnd");
    }

    // ---------- run-521 batch: PIPE + xattr family ----------
    // SQ tail is 14 -> ring slots (14+i)&7 = {6,7,0,1,2,3,4,5}.
    {
        int fxfd = open("/xur", O_CREAT | O_RDWR, 0666);
        check(fxfd >= 0, "batchC: create /xur");
        int pfd[2] = {-1, -1};
        char xname[] = "user.uring";
        char xval[16] = "uring-value!";
        char xbuf[16];
        memset(xbuf, 0, sizeof xbuf);
        char xpath[] = "/xur";
        struct sqe *s0 = (struct sqe *)sqes;
        // sqe0: PIPE ok -> 0, fills pfd
        put_sqe(sqes, 0, 62, 0, 0, (uint64_t)pfd, 0, 0, 0xc00);
        // sqe1: PIPE with fd!=0 -> EINVAL
        put_sqe(sqes, 1, 62, 1, 0, (uint64_t)pfd, 0, 0, 0xc01);
        // sqe2: FSETXATTR -> len
        put_sqe(sqes, 2, 41, fxfd, (uint64_t)xval, (uint64_t)xname,
                sizeof xval, 0, 0xc02);
        // sqe3: FSETXATTR with file_index!=0 -> EINVAL
        put_sqe(sqes, 3, 41, fxfd, (uint64_t)xval, (uint64_t)xname,
                sizeof xval, 0, 0xc03);
        s0[3].splice_fd_in = 1;
        // sqe4: FGETXATTR -> len, xbuf filled
        put_sqe(sqes, 4, 43, fxfd, (uint64_t)xbuf, (uint64_t)xname,
                sizeof xbuf, 0, 0xc04);
        // sqe5: FGETXATTR with xattr_flags!=0 -> EINVAL
        put_sqe(sqes, 5, 43, fxfd, (uint64_t)xbuf, (uint64_t)xname,
                sizeof xbuf, 1, 0xc05);
        // sqe6: SETXATTR (path variant, addr3@48) -> len
        put_sqe(sqes, 6, 42, -1, (uint64_t)xval, (uint64_t)xname,
                sizeof xval, 0, 0xc06);
        s0[6].__pad2[0] = (uint64_t)xpath;
        // sqe7: GETXATTR (path variant) -> len
        put_sqe(sqes, 7, 44, -1, (uint64_t)xbuf, (uint64_t)xname,
                sizeof xbuf, 0, 0xc07);
        s0[7].__pad2[0] = (uint64_t)xpath;
        static const int cslot[8] = {6, 7, 0, 1, 2, 3, 4, 5};
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 8; i++) arr[cslot[i]] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 22); // sq tail 14 -> 22
        long r = uring_enter(fd, 8, 0, 0);
        check(r == 8, "batchC: enter 8");
        int32_t rc[8];
        for (int i = 0; i < 8; i++)
            rc[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(rc[0] == 0 && pfd[0] >= 0 && pfd[1] >= 0, "PIPE -> fds");
        check(rc[1] == -EINVAL, "PIPE fd!=0 -> EINVAL");
        check(rc[2] == 0, "FSETXATTR -> 0");
        check(rc[3] == -EINVAL, "FSETXATTR fidx -> EINVAL");
        check(rc[4] == (int32_t)sizeof xval, "FGETXATTR -> len");
        check(rc[5] == -EINVAL, "FGETXATTR flags -> EINVAL");
        check(rc[6] == 0, "SETXATTR -> 0");
        check(rc[7] == (int32_t)sizeof xval, "GETXATTR -> len");
        check(xbuf[0] == 'u' && xbuf[11] == '!', "xattr value roundtrip");
        // PIPE data path: write one end, read the other
        if (pfd[0] >= 0 && pfd[1] >= 0) {
            char pb[8] = "pipegood";
            check(write(pfd[1], pb, 8) == 8, "pipe write");
            char pr[8];
            check(read(pfd[0], pr, 8) == 8
                  && pr[0] == 'p' && pr[7] == 'd', "pipe read");
            close(pfd[0]);
            close(pfd[1]);
        }
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume cqes
        close(fxfd);
        unlink("/xur");
    }

    // ---------- enter arg surface ----------
    {
        errno = 0;
        check(uring_enter(fd, 0, 0, 4) == -1 && errno == EINVAL,
              "enter: bad flags -> EINVAL");
        check(uring_enter(fd, 0, 0, 1) == 0,
              "enter: GETEVENTS harmless");
        errno = 0;
        check(uring_enter(0, 1, 0, 0) == -1 && errno == EBADF,
              "enter: non-uring fd -> EBADF");
    }

    // ---------- register: PROBE / EVENTFD / fixed-table ENXIO ----
    {
        unsigned char probe[8 + 24 * 8];
        memset(probe, 0, sizeof(probe));
        check(uring_register(fd, 8, probe, 24) == 0, "register: PROBE ok");
        check(probe[8 + 2] == 1 && probe[8 + 22 * 8 + 2] == 1
              && probe[8 + 23 * 8 + 2] == 1 && probe[8 + 5 * 8 + 2] == 0,
              "probe: supported-op flags");
        int efd = eventfd(0, 0);
        check(efd >= 0, "eventfd minted");
        check(uring_register(fd, 4, &efd, 1) == 0,
              "register: EVENTFD ok");
        errno = 0;
        check(uring_register(fd, 0, probe, 1) == -1 && errno == ENXIO,
              "register: BUFFERS -> ENXIO");
        errno = 0;
        check(uring_register(fd, 99, 0, 0) == -1 && errno == EINVAL,
              "register: bad opcode -> EINVAL");
        // submit one NOP; the eventfd count must bump by 1
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        uint32_t t = rd32((char *)sq + 4);
        put_sqe(sqes, 4, 0, -1, 0, 0, 0, 0, 0xeee);
        arr[t & 7] = 4; // ring slot is tail&7 — head==tail==14 here
        wr32((char *)sq + 4, t + 1);
        check(uring_enter(fd, 1, 0, 0) == 1, "enter: eventfd batch");
        // Assert the cqe is really the NOP — a wrong-slot submit would
        // post a stale sqe's result and still bump the eventfd.
        uint32_t ct = rd32((char *)cq + 4);
        check(*(uint64_t *)((char *)cq + 32 + 16 * ((ct - 1) & 15)) == 0xeee
              && *(int32_t *)((char *)cq + 32 + 16 * ((ct - 1) & 15) + 8) == 0,
              "eventfd cqe is the NOP");
        uint64_t cnt = 0;
        check(read(efd, &cnt, 8) == 8 && cnt == 1,
              "eventfd: +1 per cqe batch");
        // Dangling-eventfd generation guard (`CVE-2023-2236` class): close
        // `efd` WITHOUT `UNREGISTER_EVENTFD`, immediately mint a fresh
        // `efd2` (reusing the freed EVENTFDS slot!), submit a NOP, and
        // verify `efd2` stays un-signaled (`EAGAIN` on nonblocking read!).
        close(efd);
        int efd2 = eventfd(0, EFD_NONBLOCK);
        check(efd2 >= 0, "recycled eventfd minted");
        t = rd32((char *)sq + 4);
        put_sqe(sqes, 5, 0, -1, 0, 0, 0, 0, 0xfff);
        arr[(t) & 7] = 5;
        wr32((char *)sq + 4, t + 1);
        check(uring_enter(fd, 1, 0, 0) == 1, "enter: post-close efd submit");
        cnt = 99;
        errno = 0;
        check(read(efd2, &cnt, 8) == -1 && errno == EAGAIN,
              "closed REGISTER_EVENTFD never signals recycled eventfd");
        close(efd2);
        check(uring_register(fd, 5, 0, 0) == 0, "register: UNREG_EFD");
    }

    // ---------- poll: POLLIN while cq unread ----------
    {
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        // cq head hasn't been consumed -> POLLIN asserted
        int r = poll(&pf, 1, 0);
        check(r == 1 && (pf.revents & POLLIN), "poll: cq POLLIN");
        // consume all cqes -> empty
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        pf.revents = 0;
        r = poll(&pf, 1, 0);
        check(r == 0 || !(pf.revents & POLLIN), "poll: drained -> quiet");
    }

    // ---------- unmapped ring -> EINVAL ----------
    {
        struct u_params p2;
        memset(&p2, 0, sizeof(p2));
        int f2 = (int)uring_setup(8, &p2);
        check(f2 >= 0, "setup: second fd");
        errno = 0;
        check(uring_enter(f2, 1, 0, 0) == -1 && errno == EINVAL,
              "enter: unmapped rings -> EINVAL");
        close(f2);
    }

    close(fd);
out:
    printf("urtest: %d failures\n", fails);
    return fails;
}
