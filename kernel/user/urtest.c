// urtest — io_uring(425-427): setup params/flags/EINVAL ladder,
// the three fixed mmap offsets, SQE->CQE synchronous completions
// (NOP/READ/WRITE/bad-op), eventfd notification, PROBE +
// REGISTER_BUFFERS, EBADF on a non-uring fd.
// run-596: +16 ops (TIMEOUT family, STATX, FADVISE, MADVISE,
// OPENAT2, EPOLL_CTL, SPLICE, TEE, RENAMEAT, UNLINKAT, MKDIRAT,
// SYMLINKAT, LINKAT, FTRUNCATE) + PROBE last_op 62 / 44 ops.
#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/eventfd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/uio.h>
#include <time.h>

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

// Append one SQE at the current SQ tail (entries=8, cq cap=16);
// returns the new tail.
static uint32_t push_sqe(void *sq, void *sqes, uint32_t tail,
                         uint8_t op, int32_t fd, uint64_t off,
                         uint64_t addr, uint32_t len, uint32_t rwf,
                         uint64_t ud) {
    uint32_t *arr = (uint32_t *)((char *)sq + 32);
    put_sqe(sqes, tail & 7, op, fd, off, addr, len, rwf, ud);
    arr[tail & 7] = tail & 7;
    wr32((char *)sq + 4, tail + 1);
    return tail + 1;
}

// CQE readers: cq slot i (cap 16), user_data + res.
static uint64_t cqe_ud(void *cq, uint32_t i) {
    return *(uint64_t *)((char *)cq + 32 + 16 * (i & 15));
}
static int32_t cqe_res(void *cq, uint32_t i) {
    return *(int32_t *)((char *)cq + 32 + 16 * (i & 15) + 8);
}
static uint32_t cqe_flags(void *cq, uint32_t i) {
    return *(uint32_t *)((char *)cq + 32 + 16 * (i & 15) + 12);
}

// CQE32 ring readers: 32B stride, cap 16.
static uint64_t cqe32_ud(void *cq, uint32_t i) {
    return *(uint64_t *)((char *)cq + 32 + 32 * (i & 15));
}
static int32_t cqe32_res(void *cq, uint32_t i) {
    return *(int32_t *)((char *)cq + 32 + 32 * (i & 15) + 8);
}
static uint64_t cqe32_extra(void *cq, uint32_t i, int w) {
    return *(uint64_t *)((char *)cq + 32 + 32 * (i & 15) + 16 + 8 * w);
}

// zcrx uapi shapes (linux/io_uring/zcrx.h, v7.4-rc3)
struct z_area_reg {
    uint64_t addr, len, rq_area_token;
    uint32_t flags, dmabuf_fd;
    uint64_t __resv2[2];
};
struct z_region_desc {
    uint64_t user_addr, size;
    uint32_t flags, id;
    uint64_t mmap_offset;
    uint64_t __resv[4];
};
struct z_event_desc {
    uint64_t user_data;
    uint32_t type_mask, flags;
    uint64_t stats_offset;
    uint64_t __resv2[9];
};
struct z_ifq_reg {
    uint32_t if_idx, if_rxq, rq_entries, flags;
    uint64_t area_ptr, region_ptr;
    uint32_t offsets[4];
    uint64_t offsets_resv[2];
    uint32_t zcrx_id, rx_buf_len;
    uint64_t event_desc;
    uint64_t __resv[2];
};
struct z_ctrl {
    uint32_t zcrx_id, op;
    uint64_t __resv[2];
    uint64_t uni[6];
};
_Static_assert(sizeof(struct z_area_reg) == 48, "area_reg 48");
_Static_assert(sizeof(struct z_region_desc) == 64, "region_desc 64");
_Static_assert(sizeof(struct z_event_desc) == 96, "event_desc 96");
_Static_assert(sizeof(struct z_ifq_reg) == 96, "ifq_reg 96");
_Static_assert(sizeof(struct z_ctrl) == 72, "ctrl 72");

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
        unsigned char probe[8 + 64 * 8];
        memset(probe, 0, sizeof(probe));
        check(uring_register(fd, 8, probe, 64) == 0, "register: PROBE ok");
        check(probe[0] == 62 && probe[1] == 63,
              "probe: last_op 62, ops_len 63");
        check(probe[8 + 2] == 1 && probe[8 + 22 * 8 + 2] == 1
              && probe[8 + 23 * 8 + 2] == 1 && probe[8 + 5 * 8 + 2] == 1,
              "probe: supported-op flags");
        // run-596 + run-644 + run-650: fixed-buffer/file,
        // msg-ring, zc, waitid/futex/epoll-wait, URING_CMD and
        // READ_MULTISHOT + RECV_ZC report supported (run-656:
        // CQE32/MIXED + NODEV zcrx lands RECV_ZC).
        check(probe[8 + 11 * 8 + 2] == 1 && probe[8 + 12 * 8 + 2] == 1
              && probe[8 + 15 * 8 + 2] == 1 && probe[8 + 21 * 8 + 2] == 1
              && probe[8 + 24 * 8 + 2] == 1 && probe[8 + 25 * 8 + 2] == 1
              && probe[8 + 28 * 8 + 2] == 1 && probe[8 + 29 * 8 + 2] == 1
              && probe[8 + 30 * 8 + 2] == 1 && probe[8 + 33 * 8 + 2] == 1
              && probe[8 + 35 * 8 + 2] == 1 && probe[8 + 36 * 8 + 2] == 1
              && probe[8 + 37 * 8 + 2] == 1 && probe[8 + 38 * 8 + 2] == 1
              && probe[8 + 39 * 8 + 2] == 1 && probe[8 + 55 * 8 + 2] == 1
              && probe[8 + 62 * 8 + 2] == 1, "probe: run-596 ops supported");
        check(probe[8 + 4 * 8 + 2] == 1 && probe[8 + 20 * 8 + 2] == 1
              && probe[8 + 31 * 8 + 2] == 1 && probe[8 + 32 * 8 + 2] == 1
              && probe[8 + 40 * 8 + 2] == 1 && probe[8 + 46 * 8 + 2] == 1
              && probe[8 + 47 * 8 + 2] == 1 && probe[8 + 49 * 8 + 2] == 1
              && probe[8 + 51 * 8 + 2] == 1 && probe[8 + 52 * 8 + 2] == 1
              && probe[8 + 54 * 8 + 2] == 1 && probe[8 + 58 * 8 + 2] == 1
              && probe[8 + 59 * 8 + 2] == 1 && probe[8 + 60 * 8 + 2] == 1
              && probe[8 + 61 * 8 + 2] == 1, "probe: run-644+650 ops");
        int efd = eventfd(0, 0);
        check(efd >= 0, "eventfd minted");
        check(uring_register(fd, 4, &efd, 1) == 0,
              "register: EVENTFD ok");
        errno = 0;
        check(uring_register(fd, 0, probe, 0) == -1 && errno == EINVAL,
              "register: BUFFERS nr 0 -> EINVAL");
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

    // ---------- run-596 batch D: TIMEOUT family + FADVISE ----------
    // SQ tail is 24 -> slots 0..7; CQ tail is 24, head 22.
    {
        int rfd = open("/motd.txt", O_RDONLY);
        check(rfd >= 0, "batchD: open motd");
        struct timespec ts0 = { 0, 0 };
        struct timespec ts1 = { 1, 0 };
        struct timespec tsbad = { 0, 2000000000 };
        put_sqe(sqes, 0, 11, -1, 0, (uint64_t)&ts0, 0, 0, 0xd00);   // TIMEOUT 0 -> -ETIME
        put_sqe(sqes, 1, 0, -1, 0, 0, 0, 0, 0xd01);                 // NOP -> 0
        put_sqe(sqes, 2, 11, -1, 0, 0, 1, 0, 0xd02);                // TIMEOUT NULL cnt=1 -> 0
        put_sqe(sqes, 3, 11, -1, 0, (uint64_t)&tsbad, 0, 0, 0xd03); // TIMEOUT bad ts -> -EINVAL
        put_sqe(sqes, 4, 12, -1, 0, 0x1234, 0, 0, 0xd04);           // TIMEOUT_REMOVE -> -ENOENT
        put_sqe(sqes, 5, 12, -1, 0, 0, 0, 2, 0xd05);                // TIMEOUT_REMOVE bad flag -> -EINVAL
        put_sqe(sqes, 6, 15, -1, 0, (uint64_t)&ts1, 0, 0, 0xd06);   // LINK_TIMEOUT -> -ECANCELED
        put_sqe(sqes, 7, 24, rfd, 0, 0, 0, 0, 0xd07);               // FADVISE NORMAL -> 0
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 8; i++) arr[i] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 32); // sq tail 24 -> 32
        long r = uring_enter(fd, 8, 0, 0);
        check(r == 8, "batchD: enter 8");
        int32_t rd[8];
        for (int i = 0; i < 8; i++)
            rd[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(rd[0] == -ETIME, "TIMEOUT 0 -> -ETIME");
        check(rd[1] == 0, "TIMEOUT NOP -> 0");
        check(rd[2] == 0, "TIMEOUT count=1 -> 0");
        check(rd[3] == -EINVAL, "TIMEOUT bad ts -> -EINVAL");
        check(rd[4] == -ENOENT, "TIMEOUT_REMOVE -> -ENOENT");
        check(rd[5] == -EINVAL, "TIMEOUT_REMOVE bad flag -> -EINVAL");
        check(rd[6] == -ECANCELED, "LINK_TIMEOUT -> -ECANCELED");
        check(rd[7] == 0, "FADVISE normal -> 0");
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume cqes
        close(rfd);
    }

    // ---------- run-596 batch E: FADVISE-bad / STATX / OPENAT2 / MADVISE ----------
    // SQ tail 32 -> 40; CQ tail 32, head 32.
    {
        int rfd = open("/motd.txt", O_RDONLY);
        check(rfd >= 0, "batchE: open motd");
        char path[] = "/motd.txt";
        char relpath[] = "motd.txt"; // relative: dirfd is consulted
        unsigned char stx[256];
        unsigned char stx2[256];
        memset(stx, 0, sizeof stx);
        memset(stx2, 0, sizeof stx2);
        struct stat st;
        check(stat("/motd.txt", &st) == 0, "batchE: stat motd");
        struct open_how { uint64_t flags, mode, resolve; } how = { 0, 0, 0 };
        void *page = mmap(0, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(page != MAP_FAILED, "batchE: mmap page");
        put_sqe(sqes, 0, 24, rfd, 0, 0, 0, 6, 0xe00);          // FADVISE advice 6 -> -EINVAL
        put_sqe(sqes, 1, 21, -100, (uint64_t)stx, (uint64_t)path, 0xfff, 0, 0xe01); // STATX -> 0
        put_sqe(sqes, 2, 21, 99, (uint64_t)stx2, (uint64_t)relpath, 0xfff, 0, 0xe02);  // STATX bad dfd -> -EBADF
        put_sqe(sqes, 3, 28, -100, (uint64_t)&how, (uint64_t)path, 24, 0, 0xe03);  // OPENAT2 -> fd
        put_sqe(sqes, 4, 28, -100, (uint64_t)&how, (uint64_t)path, 16, 0, 0xe04);  // OPENAT2 len 16 -> -EINVAL
        put_sqe(sqes, 5, 25, -1, 0, (uint64_t)page, 4096, 0, 0xe05);   // MADVISE normal -> 0
        put_sqe(sqes, 6, 25, -1, 0, (uint64_t)page, 4096, 99, 0xe06);  // MADVISE advice 99 -> -EINVAL
        put_sqe(sqes, 7, 25, -1, 0, (uint64_t)page + 1, 4096, 0, 0xe07); // MADVISE unaligned -> -EINVAL
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 8; i++) arr[i] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 40); // sq tail 32 -> 40
        long r = uring_enter(fd, 8, 0, 0);
        check(r == 8, "batchE: enter 8");
        int32_t re[8];
        for (int i = 0; i < 8; i++)
            re[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(re[0] == -EINVAL, "FADVISE advice 6 -> -EINVAL");
        check(re[1] == 0, "STATX -> 0");
        check(*(uint64_t *)(stx + 40) == (uint64_t)st.st_size, "STATX size matches stat");
        check(re[2] == -EBADF, "STATX bad dirfd -> -EBADF");
        check(re[3] >= 0, "OPENAT2 motd -> fd");
        check(re[4] == -EINVAL, "OPENAT2 len 16 -> -EINVAL");
        check(re[5] == 0, "MADVISE normal -> 0");
        check(re[6] == -EINVAL, "MADVISE advice 99 -> -EINVAL");
        check(re[7] == -EINVAL, "MADVISE unaligned -> -EINVAL");
        if (re[3] >= 0) {
            char buf[16];
            check(read(re[3], buf, 16) == 16 && buf[0] == 'M', "OPENAT2 fd reads motd");
            close(re[3]);
        }
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume cqes
        close(rfd);
        if (page != MAP_FAILED) munmap(page, 4096);
    }

    // ---------- run-596 batch F: EPOLL_CTL / FTRUNCATE / MKDIRAT / RENAMEAT-flags ----------
    // SQ tail 40 -> 48; CQ tail 40, head 40. /urdir stays for batch G.
    {
        int epfd = epoll_create1(0);
        check(epfd >= 0, "batchF: epoll_create1");
        int pfd[2] = { -1, -1 };
        check(pipe(pfd) == 0, "batchF: pipe");
        int xfd = open("/xur2", O_CREAT | O_RDWR, 0666);
        check(xfd >= 0, "batchF: create /xur2");
        if (xfd >= 0) {
            char wb[100];
            memset(wb, 'x', sizeof wb);
            check(write(xfd, wb, sizeof wb) == 100, "batchF: fill /xur2");
        }
        struct epoll_event ev;
        memset(&ev, 0, sizeof ev);
        ev.events = EPOLLIN;
        char dirpath[] = "/urdir";
        char oldpath[] = "/urdir/nope";
        char newpath[] = "/urdir/nope2";
        put_sqe(sqes, 0, 29, epfd, (uint64_t)pfd[0], (uint64_t)&ev, 1, 0, 0xf00); // EPOLL_CTL ADD -> 0
        put_sqe(sqes, 1, 29, epfd, (uint64_t)pfd[0], (uint64_t)&ev, 0, 0, 0xf01); // EPOLL_CTL op 0 -> -EINVAL
        put_sqe(sqes, 2, 29, 99, (uint64_t)pfd[0], (uint64_t)&ev, 1, 0, 0xf02);   // EPOLL_CTL bad epfd -> -EBADF
        put_sqe(sqes, 3, 55, xfd, 10, 0, 0, 0, 0xf03);   // FTRUNCATE 10 -> 0
        put_sqe(sqes, 4, 55, xfd, (uint64_t)-1, 0, 0, 0, 0xf04); // FTRUNCATE -1 -> -EINVAL
        put_sqe(sqes, 5, 37, -100, 0, (uint64_t)dirpath, 0755, 0, 0xf05); // MKDIRAT -> 0
        put_sqe(sqes, 6, 37, -100, 0, (uint64_t)dirpath, 0755, 0, 0xf06); // MKDIRAT again -> -EEXIST
        put_sqe(sqes, 7, 35, -100, (uint64_t)newpath, (uint64_t)oldpath, (uint32_t)-100, 8, 0xf07); // RENAMEAT flags 8 -> -EINVAL
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 8; i++) arr[i] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 48); // sq tail 40 -> 48
        long r = uring_enter(fd, 8, 0, 0);
        check(r == 8, "batchF: enter 8");
        int32_t rf[8];
        for (int i = 0; i < 8; i++)
            rf[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(rf[0] == 0, "EPOLL_CTL ADD -> 0");
        check(rf[1] == -EINVAL, "EPOLL_CTL op 0 -> -EINVAL");
        check(rf[2] == -EBADF, "EPOLL_CTL bad epfd -> -EBADF");
        check(rf[3] == 0, "FTRUNCATE 10 -> 0");
        struct stat fst;
        check(fstat(xfd, &fst) == 0 && fst.st_size == 10, "FTRUNCATE size 10");
        check(rf[4] == -EINVAL, "FTRUNCATE -1 -> -EINVAL");
        check(rf[5] == 0, "MKDIRAT -> 0");
        check(rf[6] == -EEXIST, "MKDIRAT again -> -EEXIST");
        check(rf[7] == -EINVAL, "RENAMEAT flags 8 -> -EINVAL");
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume cqes
        close(epfd);
        close(pfd[0]);
        close(pfd[1]);
        close(xfd);
        unlink("/xur2");
    }

    // ---------- run-596 batch G: RENAMEAT / SYMLINKAT / LINKAT / UNLINKAT ----------
    // SQ tail 48 -> 56; CQ tail 48, head 48.
    {
        char f1[] = "/urdir/f1";
        char f2[] = "/urdir/f2";
        char lnk[] = "/urdir/lnk";
        char hard[] = "/urdir/hard";
        char noent[] = "/urdir/nope";
        char f3[] = "/urdir/f3";
        int cfd = open(f1, O_CREAT | O_WRONLY, 0666);
        check(cfd >= 0, "batchG: create f1");
        if (cfd >= 0) {
            check(write(cfd, "data", 4) == 4, "batchG: write f1");
            close(cfd);
        }
        put_sqe(sqes, 0, 35, -100, (uint64_t)f2, (uint64_t)f1, (uint32_t)-100, 0, 0x600); // RENAMEAT f1->f2 -> 0
        put_sqe(sqes, 1, 38, -100, (uint64_t)lnk, (uint64_t)f2, 0, 0, 0x601);            // SYMLINKAT f2->lnk -> 0
        put_sqe(sqes, 2, 39, -100, (uint64_t)hard, (uint64_t)f2, (uint32_t)-100, 0, 0x602); // LINKAT f2->hard -> 0
        put_sqe(sqes, 3, 36, -100, 0, (uint64_t)hard, 0, 0, 0x603);  // UNLINKAT hard -> 0
        put_sqe(sqes, 4, 36, -100, 0, (uint64_t)lnk, 0, 0, 0x604);   // UNLINKAT lnk -> 0
        put_sqe(sqes, 5, 36, -100, 0, (uint64_t)f2, 0, 0, 0x605);    // UNLINKAT f2 -> 0
        put_sqe(sqes, 6, 36, -100, 0, (uint64_t)noent, 0, 0, 0x606); // UNLINKAT nope -> -ENOENT
        put_sqe(sqes, 7, 35, -100, (uint64_t)f3, (uint64_t)f1, (uint32_t)-100, 0, 0x607); // RENAMEAT gone -> -ENOENT
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 8; i++) arr[i] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 56); // sq tail 48 -> 56
        long r = uring_enter(fd, 8, 0, 0);
        check(r == 8, "batchG: enter 8");
        int32_t rg[8];
        for (int i = 0; i < 8; i++)
            rg[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(rg[0] == 0, "RENAMEAT f1->f2 -> 0");
        check(rg[1] == 0, "SYMLINKAT -> 0");
        check(rg[2] == 0, "LINKAT -> 0");
        check(rg[3] == 0, "UNLINKAT hard -> 0");
        check(rg[4] == 0, "UNLINKAT lnk -> 0");
        check(rg[5] == 0, "UNLINKAT f2 -> 0");
        check(rg[6] == -ENOENT, "UNLINKAT nope -> -ENOENT");
        check(rg[7] == -ENOENT, "RENAMEAT gone -> -ENOENT");
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume cqes
        unlink(f1);
        unlink(f2);
        unlink(lnk);
        unlink(hard);
        rmdir("/urdir");
    }

    // ---------- run-596 batch H: SPLICE / TEE ----------
    // SQ tail 56 -> 60; CQ tail 56, head 56. The 4 CQEs stay
    // unread on purpose: the poll section below asserts POLLIN.
    {
        int p1[2] = { -1, -1 }, p2[2] = { -1, -1 };
        check(pipe(p1) == 0 && pipe(p2) == 0, "batchH: pipes");
        int rfd = open("/motd.txt", O_RDONLY);
        check(rfd >= 0, "batchH: open motd");
        struct sqe *s0 = (struct sqe *)sqes;
        put_sqe(sqes, 0, 30, p1[1], (uint64_t)-1, (uint64_t)-1, 16, 0, 0x700); // SPLICE file->pipe -> 16
        s0[0].splice_fd_in = rfd;
        put_sqe(sqes, 1, 30, p1[1], 0, (uint64_t)-1, 16, 0, 0x701); // SPLICE off 0 -> -EINVAL
        s0[1].splice_fd_in = rfd;
        put_sqe(sqes, 2, 33, p2[1], 0, 0, 16, 0, 0x702); // TEE p1->p2 -> 16
        s0[2].splice_fd_in = p1[0];
        put_sqe(sqes, 3, 33, p2[1], 0, 0, 16, 0x10, 0x703); // TEE bad flags -> -EINVAL
        s0[3].splice_fd_in = p1[0];
        uint32_t *arr = (uint32_t *)((char *)sq + 32);
        for (int i = 0; i < 4; i++) arr[i] = i;
        uint32_t ct0 = rd32((char *)cq + 4);
        wr32((char *)sq + 4, 60); // sq tail 56 -> 60
        long r = uring_enter(fd, 4, 0, 0);
        check(r == 4, "batchH: enter 4");
        int32_t rh[4];
        for (int i = 0; i < 4; i++)
            rh[i] = *(int32_t *)((char *)cq + 32 + 16 * ((ct0 + i) & 15) + 8);
        check(rh[0] == 16, "SPLICE file->pipe -> 16");
        check(rh[1] == -EINVAL, "SPLICE explicit off -> -EINVAL");
        check(rh[2] == 16, "TEE pipe->pipe -> 16");
        check(rh[3] == -EINVAL, "TEE bad flags -> -EINVAL");
        if (rh[0] == 16 && rh[2] == 16) {
            char b1[16], b2[16];
            check(read(p2[0], b2, 16) == 16 && b2[0] == 'M', "TEE copy in p2");
            check(read(p1[0], b1, 16) == 16 && b1[0] == 'M', "TEE source intact in p1");
            check(memcmp(b1, b2, 16) == 0, "TEE bytes equal SPLICE bytes");
        }
        close(p1[0]);
        close(p1[1]);
        close(p2[0]);
        close(p2[1]);
        close(rfd);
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

    // ---------- async: parked READ completes on write ----------
    // SQ/CQ are drained here (head==tail); track fresh CQEs from
    // ct0 = cq tail at each sub-test's start.
    {
        int pfd[2];
        check(pipe(pfd) == 0, "async read: pipe");
        char buf[16];
        memset(buf, 0, sizeof buf);
        uint32_t ct0 = rd32((char *)cq + 4);
        uint32_t t = rd32((char *)sq + 4);
        // READ 5 bytes from an empty pipe: parks, no CQE yet.
        t = push_sqe(sq, sqes, t, 22, pfd[0], -1, (uint64_t)buf, 5, 0, 0xa01);
        long r = uring_enter(fd, 1, 0, 0);
        check(r == 1, "async read: enter submits 1");
        check(rd32((char *)cq + 4) == ct0, "async read: parked, no cqe yet");
        // The write feeds the ring: wake_pollers retries the park.
        check(write(pfd[1], "hello", 5) == 5, "async read: pipe write");
        check(rd32((char *)cq + 4) == ct0 + 1, "async read: cqe posted on write");
        check(cqe_ud(cq, ct0) == 0xa01 && cqe_res(cq, ct0) == 5
              && memcmp(buf, "hello", 5) == 0, "async read: cqe + data");
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume
        close(pfd[0]); close(pfd[1]);
    }

    // ---------- async: parked POLL_ADD completes on write ----------
    {
        int pfd[2];
        check(pipe(pfd) == 0, "async poll: pipe");
        uint32_t ct0 = rd32((char *)cq + 4);
        uint32_t t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 6, pfd[0], 0, 0, 0, POLLIN, 0xa02);
        long r = uring_enter(fd, 1, 0, 0);
        check(r == 1, "async poll: enter submits 1");
        check(rd32((char *)cq + 4) == ct0, "async poll: parked, no cqe yet");
        check(write(pfd[1], "x", 1) == 1, "async poll: pipe write");
        check(rd32((char *)cq + 4) == ct0 + 1, "async poll: cqe posted on write");
        check(cqe_ud(cq, ct0) == 0xa02 && (cqe_res(cq, ct0) & POLLIN),
              "async poll: cqe POLLIN");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(pfd[0]); close(pfd[1]);
    }

    // ---------- async: ASYNC_CANCEL by user_data ----------
    {
        int pfd[2];
        check(pipe(pfd) == 0, "async cancel: pipe");
        char buf[8];
        uint32_t ct0 = rd32((char *)cq + 4);
        uint32_t t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 22, pfd[0], -1, (uint64_t)buf, 4, 0, 0xa03);
        check(uring_enter(fd, 1, 0, 0) == 1, "async cancel: park read");
        check(rd32((char *)cq + 4) == ct0, "async cancel: parked");
        // ASYNC_CANCEL by user_data; the cancelled op's -ECANCELED
        // CQE posts before the cancel op's own CQE.
        t = push_sqe(sq, sqes, t, 14, -1, 0, 0xa03, 0, 0, 0xa04);
        check(uring_enter(fd, 1, 0, 0) == 1, "async cancel: enter cancel");
        check(rd32((char *)cq + 4) == ct0 + 2, "async cancel: 2 cqes");
        check(cqe_ud(cq, ct0) == 0xa03 && cqe_res(cq, ct0) == -ECANCELED,
              "async cancel: cancelled -ECANCELED");
        check(cqe_ud(cq, ct0 + 1) == 0xa04 && cqe_res(cq, ct0 + 1) == 0,
              "async cancel: cancel op 0");
        // The cancelled read is gone: a write posts no CQE.
        check(write(pfd[1], "zzzz", 4) == 4, "async cancel: pipe write");
        check(rd32((char *)cq + 4) == ct0 + 2, "async cancel: no cqe after write");
        // Cancel of an unknown user_data answers -ENOENT.
        t = push_sqe(sq, sqes, t, 14, -1, 0, 0x999, 0, 0, 0xa05);
        check(uring_enter(fd, 1, 0, 0) == 1, "async cancel: enter unknown");
        check(cqe_ud(cq, ct0 + 2) == 0xa05 && cqe_res(cq, ct0 + 2) == -ENOENT,
              "async cancel: unknown -> -ENOENT");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(pfd[0]); close(pfd[1]);
    }

    // ---------- async: POLL_REMOVE by user_data ----------
    {
        int pfd[2];
        check(pipe(pfd) == 0, "async pollrm: pipe");
        uint32_t ct0 = rd32((char *)cq + 4);
        uint32_t t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 6, pfd[0], 0, 0, 0, POLLIN, 0xa06);
        check(uring_enter(fd, 1, 0, 0) == 1, "async pollrm: park poll");
        check(rd32((char *)cq + 4) == ct0, "async pollrm: parked");
        t = push_sqe(sq, sqes, t, 7, -1, 0, 0xa06, 0, 0, 0xa07);
        check(uring_enter(fd, 1, 0, 0) == 1, "async pollrm: enter remove");
        check(rd32((char *)cq + 4) == ct0 + 2, "async pollrm: 2 cqes");
        check(cqe_ud(cq, ct0) == 0xa06 && cqe_res(cq, ct0) == -ECANCELED,
              "async pollrm: removed -ECANCELED");
        check(cqe_ud(cq, ct0 + 1) == 0xa07 && cqe_res(cq, ct0 + 1) == 0,
              "async pollrm: remove op 0");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(pfd[0]); close(pfd[1]);
    }

    // ---------- async: TIMEOUT parks, tick posts -ETIME ----------
    {
        struct timespec ts = { 0, 200 * 1000 * 1000 };
        uint32_t ct0 = rd32((char *)cq + 4);
        uint32_t t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 11, -1, 0, (uint64_t)&ts, 0, 0, 0xa08);
        check(uring_enter(fd, 1, 0, 0) == 1, "async timeout: enter parks");
        check(rd32((char *)cq + 4) == ct0, "async timeout: parked, no cqe");
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        long r = uring_enter(fd, 0, 1, 1); // GETEVENTS min_complete=1
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long el_ms = (t1.tv_sec - t0.tv_sec) * 1000
                   + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        check(r == 0, "async timeout: getevents returns 0 submitted");
        check(rd32((char *)cq + 4) == ct0 + 1, "async timeout: cqe posted");
        check(cqe_ud(cq, ct0) == 0xa08 && cqe_res(cq, ct0) == -ETIME,
              "async timeout: -ETIME");
        check(el_ms >= 150, "async timeout: getevents blocked ~200ms");
        // Zero timeout fires at once, never parks.
        struct timespec tz = { 0, 0 };
        t = push_sqe(sq, sqes, t, 11, -1, 0, (uint64_t)&tz, 0, 0, 0xa09);
        check(uring_enter(fd, 1, 0, 0) == 1, "async timeout: zero enter");
        check(cqe_ud(cq, ct0 + 1) == 0xa09 && cqe_res(cq, ct0 + 1) == -ETIME,
              "async timeout: zero -> -ETIME at once");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
    }

    // ---------- async: GETEVENTS blocks until another task writes ----------
    {
        int pfd[2];
        check(pipe(pfd) == 0, "async fork: pipe");
        pid_t c = fork();
        if (c == 0) {
            // Child: own ring, own park, own GETEVENTS wait. The
            // parent writes after 500ms; the wait must sleep until
            // then and wake with the read's CQE. Distinct _exit
            // codes name the failing step.
            struct u_params p2;
            memset(&p2, 0, sizeof(p2));
            int cfd = (int)uring_setup(8, &p2);
            if (cfd < 0) _exit(11);
            void *csq = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, cfd, 0);
            void *ccq = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, cfd, 0x8000000);
            void *csqes = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, cfd, 0x10000000);
            if (csq == MAP_FAILED || ccq == MAP_FAILED || csqes == MAP_FAILED) _exit(12);
            char cbuf[8];
            memset(cbuf, 0, sizeof cbuf);
            uint32_t t = 0;
            t = push_sqe(csq, csqes, t, 22, pfd[0], -1, (uint64_t)cbuf, 4, 0, 0xb01);
            if (uring_enter(cfd, 1, 0, 0) != 1) _exit(13);
            if (rd32((char *)ccq + 4) != 0) _exit(14); // must park
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            long r = uring_enter(cfd, 0, 1, 1);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            long el_ms = (t1.tv_sec - t0.tv_sec) * 1000
                       + (t1.tv_nsec - t0.tv_nsec) / 1000000;
            if (r != 0) _exit(15);
            if (rd32((char *)ccq + 4) != 1) _exit(16);
            if (cqe_ud(ccq, 0) != 0xb01 || cqe_res(ccq, 0) != 4) _exit(17);
            if (memcmp(cbuf, "wake", 4) != 0) _exit(18);
            if (el_ms < 300) _exit(19); // must have slept ~500ms
            close(cfd);
            _exit(0);
        }
        check(c >= 0, "async fork: fork");
        if (c > 0) {
            usleep(500000); // let the child park + block first
            check(write(pfd[1], "wake", 4) == 4, "async fork: parent write");
            // Bounded wait: a wedged child must FAIL, never hang the suite.
            int st = 0, tries = 0;
            while (tries++ < 40 && waitpid(c, &st, WNOHANG) == 0)
                usleep(250000);
            if (tries >= 40) {
                kill(c, SIGKILL);
                waitpid(c, &st, 0);
                check(0, "async fork: child never woke");
            } else {
                check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
                      "async fork: child woke with cqe");
            }
        }
        close(pfd[0]); close(pfd[1]);
    }

    // ---------- async: PROBE lists TIMEOUT + the full opcode set ----------
    {
        unsigned char probe[8 + 64 * 8];
        memset(probe, 0, sizeof(probe));
        check(uring_register(fd, 8, probe, 64) == 0, "async probe: ok");
        check(probe[0] == 62, "async probe: last_op 62");
        check(probe[1] == 63, "async probe: ops_len 63");
        check(probe[8 + 11 * 8 + 2] == 1, "async probe: TIMEOUT supported");
        check(probe[8 + 13 * 8 + 2] == 1, "async probe: ACCEPT supported");
        check(probe[8 + 62 * 8 + 2] == 1, "async probe: PIPE supported");
        check(probe[8 + 5 * 8 + 2] == 1, "async probe: op 5 supported");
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


    // ---------- run-644: deferred ops ----------
    {
        // helpers via macros on the live ring: ct0 = cq tail before
        // a one-SQE submit; the SQE slot is (tail-1)&7 after push.
        char fbuf[64], fbuf2[64];
        memset(fbuf, 0, sizeof fbuf);
        memset(fbuf2, 0, sizeof fbuf2);
        struct iovec biov[2] = {
            { fbuf, sizeof fbuf }, { fbuf2, sizeof fbuf2 }
        };
        check(uring_register(fd, 0, biov, 2) == 0, "644: REGISTER_BUFFERS");
        errno = 0;
        check(uring_register(fd, 0, biov, 2) == -1 && errno == EBUSY,
              "644: re-register buffers -> EBUSY");
        int rfd = open("/motd.txt", O_RDONLY);
        check(rfd >= 0, "644: open motd");
        uint32_t ct0, t;
        // READ_FIXED into registered buf 0
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 4, rfd, 0, (uint64_t)fbuf, 16, 0, 0xc01);
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 0;
        check(uring_enter(fd, 1, 0, 0) == 1, "644: READ_FIXED enter");
        check(cqe_res(cq, ct0) == 16 && fbuf[0] == 'M', "644: READ_FIXED data");
        // READ_FIXED bad index -> -EINVAL; escaping window -> -EFAULT
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 4, rfd, 0, (uint64_t)fbuf, 16, 0, 0xc02);
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 9;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "644: READ_FIXED bad idx -EINVAL");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 4, rfd, 0, (uint64_t)fbuf + 60, 16, 0, 0xc03);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EFAULT, "644: READ_FIXED escape -EFAULT");
        // WRITE_FIXED + READV_FIXED through a pipe
        int pfd[2];
        check(pipe(pfd) == 0, "644: pipe");
        memcpy(fbuf2, "fixed-write!", 12);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 5, pfd[1], -1, (uint64_t)fbuf2, 12, 0, 0xc04);
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 1;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 12, "644: WRITE_FIXED 12");
        memset(fbuf, 0, sizeof fbuf);
        struct iovec riov[1] = { { fbuf, 12 } };
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 60, pfd[0], -1, (uint64_t)riov, 1, 0, 0xc05);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 12 && memcmp(fbuf, "fixed-write!", 12) == 0,
              "644: READV_FIXED data");

        // fixed files: register [rfd, -1], READ via slot 0
        int fds2[2] = { rfd, -1 };
        check(uring_register(fd, 2, fds2, 2) == 0, "644: REGISTER_FILES");
        memset(fbuf, 0, sizeof fbuf);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 22, 0, 0, (uint64_t)fbuf, 8, 0, 0xc06);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 1; // FIXED_FILE
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 8 && fbuf[0] == 'M', "644: READ fixed file");
        // empty slot -> -EBADF
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 22, 1, 0, (uint64_t)fbuf, 8, 0, 0xc07);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 1;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EBADF, "644: empty fixed slot -EBADF");
        // FILES_UPDATE op fills slot 1 with the pipe read end
        int upd[1] = { pfd[0] };
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 20, -1, 1, (uint64_t)upd, 1, 0, 0xc08);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 1, "644: FILES_UPDATE 1");
        // FIXED_FD_INSTALL slot 1 -> real fd, read pipe data via it
        check(write(pfd[1], "inst", 4) == 4, "644: pipe write inst");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 54, 1, 0, 0, 0, 0, 0xc09);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 1;
        uring_enter(fd, 1, 0, 0);
        int ifd = cqe_res(cq, ct0);
        check(ifd >= 0, "644: FIXED_FD_INSTALL minted");
        char ib[8] = {0};
        check(ifd >= 0 && read(ifd, ib, 4) == 4 && memcmp(ib, "inst", 4) == 0,
              "644: installed fd reads");
        if (ifd >= 0) close(ifd);
        // CLOSE file_slot 2 (slot 1 + 1)
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 19, 0, 0, 0, 0, 0, 0xc0a);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 2;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 0, "644: CLOSE fixed slot");

        // PROVIDE_BUFFERS + BUFFER_SELECT read
        static char pool[2][32];
        memset(pool, 0, sizeof pool);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 31, 2, 10, (uint64_t)pool, 32, 0, 0xc0b);
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7; // bgid
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 0, "644: PROVIDE_BUFFERS");
        check(write(pfd[1], "selbuf", 6) == 6, "644: pipe write selbuf");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 22, pfd[0], -1, 0, 32, 0, 0xc0c);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20; // BUFFER_SELECT
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        uint32_t cfl = *(uint32_t *)((char *)cq + 32 + 16 * (ct0 & 15) + 12);
        check(cqe_res(cq, ct0) == 6 && memcmp(pool[0], "selbuf", 6) == 0,
              "644: BUFFER_SELECT read data");
        check(cfl == (1u | (10u << 16)), "644: cqe F_BUFFER|bid10");
        // drain second buffer, third read -> -ENOBUFS
        check(write(pfd[1], "two", 3) == 3, "644: pipe write two");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 22, pfd[0], -1, 0, 32, 0, 0xc0d);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        cfl = *(uint32_t *)((char *)cq + 32 + 16 * (ct0 & 15) + 12);
        check(cqe_res(cq, ct0) == 3 && cfl == (1u | (11u << 16)),
              "644: second provided buffer bid11");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 22, pfd[0], -1, 0, 32, 0, 0xc0e);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -ENOBUFS, "644: empty group -ENOBUFS");
        // REMOVE_BUFFERS on a missing group -> -ENOENT
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 32, 1, 0, 0, 0, 0, 0xc0f);
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -ENOENT, "644: REMOVE missing -ENOENT");
        close(pfd[0]); close(pfd[1]);

        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume (cq cap 16)
        // SEND_ZC / SENDMSG_ZC / fixed-buf SEND+RECV on socketpair
        int sv[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "644: socketpair");
        memcpy(fbuf, "zc-data", 7);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 47, sv[0], 0, (uint64_t)fbuf, 7, 0, 0xc10);
        ((struct sqe *)sqes)[(t - 1) & 7].ioprio = 4; // FIXED_BUF
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 0;
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = 0xc11; // addr3 notif ud
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cq + 4) == ct0 + 2, "644: SEND_ZC 2 cqes");
        cfl = *(uint32_t *)((char *)cq + 32 + 16 * (ct0 & 15) + 12);
        check(cqe_res(cq, ct0) == 7 && cfl == 2, "644: SEND_ZC res+F_MORE");
        cfl = *(uint32_t *)((char *)cq + 32 + 16 * ((ct0 + 1) & 15) + 12);
        check(cqe_ud(cq, ct0 + 1) == 0xc11 && cqe_res(cq, ct0 + 1) == 0
              && cfl == 8, "644: SEND_ZC notif F_NOTIF");
        char sb[16] = {0};
        check(recv(sv[1], sb, 7, 0) == 7 && memcmp(sb, "zc-data", 7) == 0,
              "644: SEND_ZC bytes arrived");
        // RECV fixed buf
        check(send(sv[1], "back", 4, 0) == 4, "644: peer send");
        memset(fbuf2, 0, sizeof fbuf2);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 27, sv[0], 0, (uint64_t)fbuf2, 4, 0, 0xc12);
        ((struct sqe *)sqes)[(t - 1) & 7].ioprio = 4;
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 1;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 4 && memcmp(fbuf2, "back", 4) == 0,
              "644: RECV fixed buf");
        // SEND_ZC bad fd: single error cqe, no notif
        int badfd = dup(sv[0]); close(badfd);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 47, badfd, 0, (uint64_t)fbuf, 4, 0, 0xc13);
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cq + 4) == ct0 + 1 && cqe_res(cq, ct0) < 0,
              "644: SEND_ZC bad fd 1 error cqe");
        close(sv[0]); close(sv[1]);

        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume (cq cap 16)
        // FUTEX_WAIT park + FUTEX_WAKE op; mismatch -EAGAIN
        static volatile uint32_t fword = 42;
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 51, 2 /*FUTEX_32*/, 41, (uint64_t)&fword, 0, 0, 0xc14);
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = ~0u; // mask
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EAGAIN, "644: FUTEX_WAIT mismatch -EAGAIN");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 51, 2, 42, (uint64_t)&fword, 0, 0, 0xc15);
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = ~0u;
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cq + 4) == ct0, "644: FUTEX_WAIT parked");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 52, 2, 1, (uint64_t)&fword, 0, 0, 0xc16);
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = ~0u;
        uring_enter(fd, 1, 0, 0);
        check(cqe_ud(cq, ct0) == 0xc15 && cqe_res(cq, ct0) == 0,
              "644: FUTEX_WAIT woken res 0");
        check(cqe_ud(cq, ct0 + 1) == 0xc16 && cqe_res(cq, ct0 + 1) == 1,
              "644: FUTEX_WAKE res 1");
        // FUTEX_WAITV park, wake second word via syscall futex
        static volatile uint32_t fw2[2] = { 1, 2 };
        struct { uint64_t val, uaddr; uint32_t flags, res; } waitv[2] = {
            { 1, (uint64_t)&fw2[0], 2, 0 }, { 2, (uint64_t)&fw2[1], 2, 0 }
        };
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 53, 0, 0, (uint64_t)waitv, 2, 0, 0xc17);
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cq + 4) == ct0, "644: FUTEX_WAITV parked");
        long fw = syscall(202, &fw2[1], 1 /*FUTEX_WAKE*/, 1, 0, 0, 0);
        check(fw == 1, "644: syscall FUTEX_WAKE counts uring waiter");
        check(cqe_ud(cq, ct0) == 0xc17 && cqe_res(cq, ct0) == 1,
              "644: FUTEX_WAITV res index 1");

        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume (cq cap 16)
        // EPOLL_WAIT park + ready
        int ep = epoll_create1(0);
        int pp[2];
        check(ep >= 0 && pipe(pp) == 0, "644: epoll+pipe");
        struct epoll_event ev = { .events = EPOLLIN, .data.fd = pp[0] };
        check(epoll_ctl(ep, EPOLL_CTL_ADD, pp[0], &ev) == 0, "644: epoll ctl");
        struct epoll_event evs[2];
        memset(evs, 0, sizeof evs);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 59, ep, 0, (uint64_t)evs, 2, 0, 0xc18);
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cq + 4) == ct0, "644: EPOLL_WAIT parked");
        check(write(pp[1], "e", 1) == 1, "644: epoll pipe write");
        check(rd32((char *)cq + 4) == ct0 + 1 && cqe_res(cq, ct0) == 1
              && evs[0].data.fd == pp[0], "644: EPOLL_WAIT cqe+event");
        close(pp[0]); close(pp[1]); close(ep);

        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume (cq cap 16)
        // WAITID: child exits, parked wait collects it
        pid_t c = fork();
        if (c == 0) _exit(7);
        check(c > 0, "644: waitid fork");
        static unsigned char siginfo[128];
        memset(siginfo, 0, sizeof siginfo);
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        // len=P_PID(1), fd=pid, off=infop, fidx=WEXITED(4)
        t = push_sqe(sq, sqes, t, 50, (int)c, (uint64_t)siginfo, 0, 1, 0, 0xc19);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 4;
        uring_enter(fd, 1, 0, 0);
        for (int i = 0; i < 40 && rd32((char *)cq + 4) == ct0; i++)
            usleep(50000);
        check(rd32((char *)cq + 4) == ct0 + 1 && cqe_res(cq, ct0) == 0,
              "644: WAITID cqe 0");
        check(*(int *)(siginfo + 16) == (int)c, "644: WAITID si_pid");
        check(*(int *)(siginfo + 24) == 7, "644: WAITID si_status 7");
        // WAITID again on reaped child -> -ECHILD
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 50, (int)c, (uint64_t)siginfo, 0, 1, 0, 0xc1a);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 4;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -ECHILD, "644: WAITID reaped -ECHILD");

        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume (cq cap 16)
        // MSG_RING DATA + SEND_FD to a second ring
        struct u_params p3;
        memset(&p3, 0, sizeof(p3));
        int fd2 = (int)uring_setup(8, &p3);
        check(fd2 >= 0, "644: second ring");
        void *cq2 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd2, 0x8000000);
        void *sq2 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd2, 0);
        void *sqes2 = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd2, 0x10000000);
        check(cq2 != MAP_FAILED && sq2 != MAP_FAILED && sqes2 != MAP_FAILED,
              "644: second ring mmap");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        // addr=MSG_DATA(0), off=target ud, len=target res
        t = push_sqe(sq, sqes, t, 40, fd2, 0xd01, 0, 123, 0, 0xc1b);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 0, "644: MSG_RING DATA own cqe 0");
        check(cqe_ud(cq2, 0) == 0xd01 && cqe_res(cq2, 0) == 123,
              "644: MSG_RING DATA target cqe");
        // target sparse file table via FILES2, then SEND_FD slot0->slot0
        struct { uint32_t nr, flags; uint64_t resv2, data, tags; } rr =
            { 2, 1, 0, 0, 0 };
        check(uring_register(fd2, 13, &rr, 32) == 0, "644: FILES2 sparse");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        // addr=MSG_SEND_FD(1), off=target ud, fidx=dst slot+1, a3=src slot
        t = push_sqe(sq, sqes, t, 40, fd2, 0xd02, 1, 0, 0, 0xc1c);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 1;
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = 0;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 0, "644: MSG_SEND_FD own cqe slot 0");
        check(cqe_ud(cq2, 1) == 0xd02 && cqe_res(cq2, 1) == 0,
              "644: MSG_SEND_FD target cqe");
        // MSG_RING to a non-ring fd -> -EBADFD
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 40, rfd, 0xd03, 0, 1, 0, 0xc1d);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EBADFD, "644: MSG_RING non-ring -EBADFD");
        close(fd2);

        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume (cq cap 16)
        // unregister tables; READ_FIXED then -EINVAL
        check(uring_register(fd, 3, 0, 0) == 0, "644: UNREGISTER_FILES");
        check(uring_register(fd, 1, 0, 0) == 0, "644: UNREGISTER_BUFFERS");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 4, rfd, 0, (uint64_t)fbuf, 8, 0, 0xc1e);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "644: READ_FIXED unregistered -EINVAL");
        close(rfd);
        wr32((char *)cq + 0, rd32((char *)cq + 4)); // consume all
    }

    // ---------- run-650: buffer rings, READ_MULTISHOT, URING_CMD ----------
    {
        struct bring_ent { uint64_t addr; uint32_t len; uint16_t bid, resv; };
        struct buf_reg { uint64_t ring_addr; uint32_t ring_entries;
                         uint16_t bgid, flags; uint32_t min_left;
                         uint32_t resv[5]; };
        struct buf_status { uint32_t buf_group, head; uint32_t resv[8]; };
        static struct bring_ent bring[4];
        static char mbuf[4][8];
        uint32_t ct0, t;
        // register ladder
        struct buf_reg reg;
        memset(&reg, 0, sizeof(reg));
        reg.ring_addr = (uint64_t)bring; reg.ring_entries = 3; reg.bgid = 7;
        errno = 0;
        check(uring_register(fd, 22, &reg, 1) == -1 && errno == EINVAL,
              "650: pbuf ring entries !pow2 -> EINVAL");
        reg.ring_entries = 4; reg.flags = 4;
        errno = 0;
        check(uring_register(fd, 22, &reg, 1) == -1 && errno == EINVAL,
              "650: pbuf ring bad flags -> EINVAL");
        reg.flags = 0; reg.min_left = 4;
        errno = 0;
        check(uring_register(fd, 22, &reg, 1) == -1 && errno == EINVAL,
              "650: pbuf ring min_left w/o INC -> EINVAL");
        reg.min_left = 0;
        check(uring_register(fd, 22, &reg, 1) == 0, "650: REGISTER_PBUF_RING");
        errno = 0;
        check(uring_register(fd, 22, &reg, 1) == -1 && errno == EEXIST,
              "650: pbuf ring re-register -> EEXIST");
        struct buf_reg unreg; memset(&unreg, 0, sizeof(unreg));
        unreg.bgid = 99;
        errno = 0;
        check(uring_register(fd, 23, &unreg, 1) == -1 && errno == ENOENT,
              "650: unregister unknown ring -> ENOENT");
        struct buf_status bst; memset(&bst, 0, sizeof(bst));
        bst.buf_group = 7;
        check(uring_register(fd, 26, &bst, 1) == 0 && bst.head == 0,
              "650: PBUF_STATUS head 0");
        // fill ring: 4 buffers, bids 10..13, tail overlaid at +14
        for (int i = 0; i < 4; i++) {
            memset(mbuf[i], 0, 8);
            bring[i].addr = (uint64_t)mbuf[i];
            bring[i].len = 8;
            bring[i].bid = 10 + i;
            bring[i].resv = 0;
        }
        *(uint16_t *)((char *)bring + 14) = 4;
        // PROVIDE_BUFFERS on a ring group -> -EINVAL
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 31, 1, 0, (uint64_t)mbuf[0], 8, 0, 0xd50);
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "650: PROVIDE on ring group -EINVAL");
        wr32((char *)cq + 0, rd32((char *)cq + 4));

        // READ_MULTISHOT over a pipe: 2 chunks, re-arm, EOF terminal
        int mp[2];
        check(pipe(mp) == 0, "650: mshot pipe");
        check(write(mp[1], "hello-world-1234", 16) == 16, "650: mshot write 16");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 49, mp[0], 0, 0, 0, 0, 0xd51);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20; // BUFFER_SELECT
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        check(uring_enter(fd, 1, 0, 0) == 1, "650: READ_MULTISHOT enter");
        check(rd32((char *)cq + 4) == ct0 + 2, "650: mshot 2 chunk CQEs");
        check(cqe_res(cq, ct0) == 8
              && cqe_flags(cq, ct0) == (2 | 1 | (10u << 16))
              && memcmp(mbuf[0], "hello-wo", 8) == 0,
              "650: mshot chunk0 F_MORE|F_BUFFER bid10");
        check(cqe_res(cq, ct0 + 1) == 8
              && cqe_flags(cq, ct0 + 1) == (2 | 1 | (11u << 16))
              && memcmp(mbuf[1], "rld-1234", 8) == 0,
              "650: mshot chunk1 bid11");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        check(write(mp[1], "xy", 2) == 2, "650: mshot write xy");
        uring_enter(fd, 0, 0, 0);
        ct0 = rd32((char *)cq + 4) - 1;
        check(cqe_res(cq, ct0) == 2
              && cqe_flags(cq, ct0) == (2 | 1 | (12u << 16))
              && memcmp(mbuf[2], "xy", 2) == 0,
              "650: mshot re-armed chunk bid12");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(mp[1]);
        uring_enter(fd, 0, 0, 0);
        ct0 = rd32((char *)cq + 4) - 1;
        check(cqe_ud(cq, ct0) == 0xd51 && cqe_res(cq, ct0) == 0
              && cqe_flags(cq, ct0) == 0,
              "650: mshot EOF terminal, no F_MORE");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        memset(&bst, 0, sizeof(bst)); bst.buf_group = 7;
        check(uring_register(fd, 26, &bst, 1) == 0 && bst.head == 3,
              "650: PBUF_STATUS head 3 after 3 chunks");
        close(mp[0]);

        // prep errors + ENOBUFS + RECV_ZC
        check(pipe(mp) == 0, "650: pipe2");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 49, mp[0], 0, 0, 0, 0, 0xd52);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL,
              "650: mshot w/o BUFFER_SELECT -EINVAL");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 49, mp[0], 0, 0x1000, 0, 0, 0xd53);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "650: mshot addr!=0 -EINVAL");
        int mfd = open("/motd.txt", O_RDONLY);
        check(mfd >= 0, "650: open motd");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 49, mfd, 0, 0, 0, 0, 0xd54);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 7;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EBADFD, "650: mshot regular file -EBADFD");
        close(mfd);
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        // ENOBUFS: group 8 does not exist; data arrival terminates
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 49, mp[0], 0, 0, 0, 0, 0xd55);
        ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
        ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 8;
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cq + 4) == ct0, "650: mshot parks, no CQE yet");
        check(write(mp[1], "z", 1) == 1, "650: write z");
        uring_enter(fd, 0, 0, 0);
        check(cqe_res(cq, ct0) == -ENOBUFS
              && cqe_flags(cq, ct0) == 0,
              "650: mshot ENOBUFS terminal");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 58, mp[0], 0, 0, 0, 1, 0xd56);
        ((struct sqe *)sqes)[(t - 1) & 7].ioprio = 2; // MULTISHOT
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "650: RECV_ZC -EINVAL (no zcrx)");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(mp[0]); close(mp[1]);

        // INC ring: partial consumption with F_BUF_MORE
        static struct bring_ent iring[2];
        static char ibuf[16];
        memset(ibuf, 0, sizeof(ibuf));
        memset(&reg, 0, sizeof(reg));
        reg.ring_addr = (uint64_t)iring; reg.ring_entries = 2;
        reg.bgid = 9; reg.flags = 2; reg.min_left = 4; // INC
        check(uring_register(fd, 22, &reg, 1) == 0, "650: INC ring register");
        iring[0].addr = (uint64_t)ibuf; iring[0].len = 16;
        iring[0].bid = 20; iring[0].resv = 0;
        *(uint16_t *)((char *)iring + 14) = 1;
        check(pipe(mp) == 0, "650: inc pipe");
        const char *chunks[3] = { "abcd", "efghijkl", "mnop" };
        int clen[3] = { 4, 8, 4 };
        for (int i = 0; i < 3; i++) {
            check(write(mp[1], chunks[i], clen[i]) == clen[i],
                  "650: inc write");
            ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
            t = push_sqe(sq, sqes, t, 22, mp[0], -1, 0, 0, 0, 0xd57 + i);
            ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
            ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 9;
            uring_enter(fd, 1, 0, 0);
            uint32_t want = 1 | (20u << 16) | (i < 2 ? 0x10 : 0);
            check(cqe_res(cq, ct0) == clen[i]
                  && cqe_flags(cq, ct0) == want,
                  "650: inc READ flags");
            wr32((char *)cq + 0, rd32((char *)cq + 4));
        }
        check(memcmp(ibuf, "abcdefghijklmnop", 16) == 0,
              "650: inc buffer assembled");
        memset(&bst, 0, sizeof(bst)); bst.buf_group = 9;
        check(uring_register(fd, 26, &bst, 1) == 0 && bst.head == 1,
              "650: inc head 1 after full consumption");
        close(mp[0]); close(mp[1]);

        // MMAP ring form
        memset(&reg, 0, sizeof(reg));
        reg.ring_entries = 4; reg.bgid = 11; reg.flags = 1; // MMAP
        check(uring_register(fd, 22, &reg, 1) == 0, "650: MMAP ring register");
        struct bring_ent *mring = mmap(0, 4096, PROT_READ | PROT_WRITE,
                                       MAP_SHARED, fd,
                                       0x80000000ULL | (11ULL << 16));
        check(mring != MAP_FAILED, "650: MMAP ring mmap");
        static char mmbuf[8];
        memset(mmbuf, 0, sizeof(mmbuf));
        if (mring != MAP_FAILED) {
            mring[0].addr = (uint64_t)mmbuf; mring[0].len = 8;
            mring[0].bid = 30; mring[0].resv = 0;
            *(uint16_t *)((char *)mring + 14) = 1;
            check(pipe(mp) == 0, "650: mmap pipe");
            check(write(mp[1], "mmap!", 5) == 5, "650: mmap write");
            ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
            t = push_sqe(sq, sqes, t, 22, mp[0], -1, 0, 0, 0, 0xd5a);
            ((struct sqe *)sqes)[(t - 1) & 7].flags = 0x20;
            ((struct sqe *)sqes)[(t - 1) & 7].buf_index = 11;
            uring_enter(fd, 1, 0, 0);
            check(cqe_res(cq, ct0) == 5
                  && cqe_flags(cq, ct0) == (1 | (30u << 16))
                  && memcmp(mmbuf, "mmap!", 5) == 0,
                  "650: MMAP ring READ select");
            wr32((char *)cq + 0, rd32((char *)cq + 4));
            close(mp[0]); close(mp[1]);
        }
        memset(&unreg, 0, sizeof(unreg)); unreg.bgid = 11;
        check(uring_register(fd, 23, &unreg, 1) == 0,
              "650: unregister MMAP ring");
        memset(&bst, 0, sizeof(bst)); bst.buf_group = 11;
        errno = 0;
        check(uring_register(fd, 26, &bst, 1) == -1 && errno == ENOENT,
              "650: status after unregister -> ENOENT");

        // URING_CMD on a socketpair
        int sv[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0,
              "650: socketpair");
        check(write(sv[1], "ping", 4) == 4, "650: sv write");
        // SIOCINQ (cmd_op 0)
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 0, 0, 0, 0, 0xd60);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 4, "650: URING_CMD SIOCINQ 4");
        // SIOCOUTQ (cmd_op 1) on the sender
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[1], 1, 0, 0, 0, 0xd61);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 4, "650: URING_CMD SIOCOUTQ 4");
        // GETSOCKOPT SOL_SOCKET/SO_TYPE: addr=level|optname<<32,
        // a3=optval, fidx=optlen; result is the optlen
        int optv = 0;
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 2,
                     1 | (3ULL << 32), 0, 0, 0xd62);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 4;
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = (uint64_t)&optv;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 4 && optv == SOCK_STREAM,
              "650: URING_CMD GETSOCKOPT SO_TYPE");
        // non-SOL_SOCKET level -> -EOPNOTSUPP
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 2,
                     6 | (1ULL << 32), 0, 0, 0xd63);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 4;
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = (uint64_t)&optv;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EOPNOTSUPP,
              "650: URING_CMD GETSOCKOPT level!=SOL_SOCKET");
        // SETSOCKOPT SO_PASSCRED=1
        optv = 1;
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 3,
                     1 | (16ULL << 32), 0, 0, 0xd64);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 4;
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = (uint64_t)&optv;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 0, "650: URING_CMD SETSOCKOPT");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        // GETSOCKNAME peer=0: addr=uaddr, a3=ulen*, fidx=peer
        char sa[128]; unsigned salen = sizeof(sa);
        memset(sa, 0, sizeof(sa));
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 5, (uint64_t)sa, 0, 0, 0xd65);
        ((struct sqe *)sqes)[(t - 1) & 7].splice_fd_in = 0;
        ((struct sqe *)sqes)[(t - 1) & 7].__pad2[0] = (uint64_t)&salen;
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == 0
              && *(uint16_t *)sa == AF_UNIX,
              "650: URING_CMD GETSOCKNAME");
        // TX_TIMESTAMP -> -EINVAL (no CQE32); unknown -> -EOPNOTSUPP
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 4, 0, 0, 0, 0xd66);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "650: URING_CMD TX_TIMESTAMP");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 99, 0, 0, 0, 0xd67);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EOPNOTSUPP, "650: URING_CMD unknown op");
        // bad uring_cmd_flags -> -EINVAL
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, sv[0], 0, 0, 0, 4, 0xd68);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL, "650: URING_CMD bad flags");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        // URING_CMD on a non-socket -> -EOPNOTSUPP
        check(pipe(mp) == 0, "650: cmd pipe");
        ct0 = rd32((char *)cq + 4); t = rd32((char *)sq + 4);
        t = push_sqe(sq, sqes, t, 46, mp[0], 0, 0, 0, 0, 0xd69);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EOPNOTSUPP,
              "650: URING_CMD non-socket -EOPNOTSUPP");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(mp[0]); close(mp[1]);
        close(sv[0]); close(sv[1]);
        memset(&unreg, 0, sizeof(unreg)); unreg.bgid = 7;
        check(uring_register(fd, 23, &unreg, 1) == 0,
              "650: unregister ring 7");
        memset(&unreg, 0, sizeof(unreg)); unreg.bgid = 9;
        check(uring_register(fd, 23, &unreg, 1) == 0,
              "650: unregister ring 9");
    }

    // ---------- run-656: CQE32/CQE_MIXED + zcrx RECV_ZC ----------
    {
        // setup flag ladder (io_uring_sanitise_params)
        memset(&p, 0, sizeof(p)); p.flags = (1u << 11) | (1u << 18);
        errno = 0;
        check(uring_setup(8, &p) == -1 && errno == EINVAL,
              "656: CQE32|CQE_MIXED -> EINVAL");
        memset(&p, 0, sizeof(p)); p.flags = (1u << 13);
        errno = 0;
        check(uring_setup(8, &p) == -1 && errno == EINVAL,
              "656: DEFER w/o SINGLE_ISSUER -> EINVAL");
        memset(&p, 0, sizeof(p)); p.flags = 2; // SQPOLL
        errno = 0;
        check(uring_setup(8, &p) == -1 && errno == EINVAL,
              "656: SQPOLL still EINVAL");

        // --- CQE32 ring: every CQE is 32B ---
        memset(&p, 0, sizeof(p)); p.flags = (1u << 11);
        int fdA = (int)uring_setup(8, &p);
        check(fdA >= 0 && p.flags == (1u << 11), "656: CQE32 setup");
        void *sqA = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fdA, 0);
        void *cqA = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fdA, 0x8000000);
        void *sqesA = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fdA, 0x10000000);
        check(sqA != MAP_FAILED && cqA != MAP_FAILED && sqesA != MAP_FAILED,
              "656: CQE32 mmaps");
        uint32_t tA = 0;
        tA = push_sqe(sqA, sqesA, tA, 0, -1, 0, 0, 0, 0, 0xe10);
        check(uring_enter(fdA, 1, 0, 0) == 1, "656: CQE32 NOP enter");
        check(rd32((char *)cqA + 4) == 1 && cqe32_ud(cqA, 0) == 0xe10
              && cqe32_res(cqA, 0) == 0 && cqe32_extra(cqA, 0, 0) == 0
              && cqe32_extra(cqA, 0, 1) == 0,
              "656: CQE32 plain NOP 32B zero extra");
        // NOP INJECT_RESULT|CQE32: res=len, extra = off/addr
        tA = push_sqe(sqA, sqesA, tA, 0, -1, 0x1122334455667788ULL,
                      0x99, 0xfffffff9u, 0x21, 0xe11);
        uring_enter(fdA, 1, 0, 0);
        check(cqe32_res(cqA, 1) == -7
              && cqe32_extra(cqA, 1, 0) == 0x1122334455667788ULL
              && cqe32_extra(cqA, 1, 1) == 0x99,
              "656: NOP_CQE32 inject+extra");
        // NOP bad flag bit
        tA = push_sqe(sqA, sqesA, tA, 0, -1, 0, 0, 0, 0x40, 0xe12);
        uring_enter(fdA, 1, 0, 0);
        check(cqe32_res(cqA, 2) == -EINVAL, "656: NOP bad flags -EINVAL");
        // MSG_RING F_32 from the plain ring into the CQE32 ring
        uint32_t t0 = rd32((char *)sq + 4);
        t0 = push_sqe(sq, sqes, t0, 40, fdA, 0xe13, 0, 5, 2, 0xe14);
        ((struct sqe *)sqes)[(t0 - 1) & 7].splice_fd_in = 0x8000;
        uring_enter(fd, 1, 0, 0);
        check(rd32((char *)cqA + 4) == 4 && cqe32_ud(cqA, 3) == 0xe13
              && cqe32_res(cqA, 3) == 5,
              "656: MSG_RING F_32 into CQE32 ring");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        // NOP_CQE32 on the plain main ring -> -EINVAL
        t0 = rd32((char *)sq + 4);
        uint32_t ct0 = rd32((char *)cq + 4);
        t0 = push_sqe(sq, sqes, t0, 0, -1, 1, 2, 0, 0x20, 0xe15);
        uring_enter(fd, 1, 0, 0);
        check(cqe_res(cq, ct0) == -EINVAL,
              "656: NOP_CQE32 plain ring -EINVAL");
        wr32((char *)cq + 0, rd32((char *)cq + 4));
        close(fdA);

        // --- CQE_MIXED + SINGLE_ISSUER + DEFER_TASKRUN ring ---
        memset(&p, 0, sizeof(p));
        p.flags = (1u << 18) | (1u << 12) | (1u << 13);
        int fdB = (int)uring_setup(8, &p);
        check(fdB >= 0, "656: MIXED setup");
        void *sqB = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fdB, 0);
        void *cqB = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fdB, 0x8000000);
        void *sqesB = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fdB, 0x10000000);
        check(sqB != MAP_FAILED && cqB != MAP_FAILED && sqesB != MAP_FAILED,
              "656: MIXED mmaps");
        uint32_t tB = 0;
        tB = push_sqe(sqB, sqesB, tB, 0, -1, 0, 0, 0, 0, 0xe20);
        uring_enter(fdB, 1, 0, 0);
        check(rd32((char *)cqB + 4) == 1 && cqe_ud(cqB, 0) == 0xe20
              && cqe_flags(cqB, 0) == 0,
              "656: MIXED plain NOP 16B");
        tB = push_sqe(sqB, sqesB, tB, 0, -1, 0xaa, 0xbb, 3, 0x21, 0xe21);
        uring_enter(fdB, 1, 0, 0);
        check(rd32((char *)cqB + 4) == 3 && cqe_res(cqB, 1) == 3
              && cqe_flags(cqB, 1) == 0x8000
              && *(uint64_t *)((char *)cqB + 32 + 16 * 2) == 0xaa
              && *(uint64_t *)((char *)cqB + 32 + 16 * 2 + 8) == 0xbb,
              "656: MIXED NOP_CQE32 F_32 two slots");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // F_SKIP wrap filler: walk tail to slot 15, post big
        while ((rd32((char *)cqB + 4) & 15) != 15) {
            tB = push_sqe(sqB, sqesB, tB, 0, -1, 0, 0, 0, 0, 0xe22);
            uring_enter(fdB, 1, 0, 0);
            wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        }
        uint32_t tailB = rd32((char *)cqB + 4);
        tB = push_sqe(sqB, sqesB, tB, 0, -1, 0xcc, 0xdd, 0, 0x20, 0xe23);
        uring_enter(fdB, 1, 0, 0);
        check(rd32((char *)cqB + 4) == tailB + 3
              && cqe_flags(cqB, 15) == 0x20 && cqe_ud(cqB, 15) == 0
              && cqe_ud(cqB, 0) == 0xe23 && cqe_flags(cqB, 0) == 0x8000
              && *(uint64_t *)((char *)cqB + 32 + 16) == 0xcc,
              "656: MIXED F_SKIP filler at wrap");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));

        // --- zcrx registration ladder ---
        char *area = mmap(0, 8192, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        char *region = mmap(0, 8192, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(area != MAP_FAILED && region != MAP_FAILED, "656: area/region mmap");
        struct z_area_reg areg; struct z_region_desc rdesc;
        struct z_ifq_reg ireg; struct z_event_desc edesc;
        memset(&areg, 0, sizeof(areg));
        areg.addr = (uint64_t)area; areg.len = 8192;
        memset(&rdesc, 0, sizeof(rdesc));
        rdesc.user_addr = (uint64_t)region; rdesc.size = 8192; rdesc.flags = 1;
        memset(&edesc, 0, sizeof(edesc));
        edesc.user_data = 0xeff0; edesc.type_mask = 2; // COPY
        edesc.flags = 1; edesc.stats_offset = 4096;
        memset(&ireg, 0, sizeof(ireg));
        ireg.rq_entries = 4; ireg.flags = 2; // NODEV
        ireg.area_ptr = (uint64_t)&areg;
        ireg.region_ptr = (uint64_t)&rdesc;
        ireg.event_desc = (uint64_t)&edesc;
        errno = 0;
        check(uring_register(fd, 32, &ireg, 1) == -1 && errno == EINVAL,
              "656: zcrx on plain ring EINVAL");
        errno = 0;
        check(uring_register(fdB, 32, &ireg, 0) == -1 && errno == EINVAL,
              "656: zcrx nr_args 0 EINVAL");
        struct z_ifq_reg bad = ireg; bad.__resv[0] = 1;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EINVAL,
              "656: zcrx resv EINVAL");
        bad = ireg; bad.flags = 4;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EINVAL,
              "656: zcrx bad reg flags EINVAL");
        bad = ireg; bad.rq_entries = 0;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EINVAL,
              "656: zcrx rq_entries 0 EINVAL");
        bad = ireg; bad.if_idx = 1;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EINVAL,
              "656: NODEV with if_idx EINVAL");
        bad = ireg; bad.rx_buf_len = 8192;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EOPNOTSUPP,
              "656: rx_buf_len 8192 NODEV EOPNOTSUPP");
        bad = ireg; bad.rx_buf_len = 3;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EINVAL,
              "656: rx_buf_len 3 EINVAL");
        ireg.flags = 0; ireg.if_idx = 99;
        errno = 0;
        long zr = uring_register(fdB, 32, &ireg, 1);
        { int ze = errno;
          if (!(zr == -1 && ze == ENODEV))
              printf("656 diag ENODEV: ret=%ld errno=%d flags=%u if=%u rq=%u\n", zr, ze, ireg.flags, ireg.if_idx, ireg.rq_entries);
          check(zr == -1 && ze == ENODEV,
              "656: device ifq unknown if ENODEV");
        }
        ireg.if_idx = 1;
        errno = 0;
        zr = uring_register(fdB, 32, &ireg, 1);
        { int ze = errno;
          if (!(zr == -1 && ze == EOPNOTSUPP))
              printf("656 diag EOPNOTSUPP: ret=%ld errno=%d\n", zr, ze);
          check(zr == -1 && ze == EOPNOTSUPP,
              "656: device ifq lo EOPNOTSUPP");
        }
        ireg.flags = 2; ireg.if_idx = 0;
        bad = ireg; bad.flags = 1; bad.rq_entries = 0;
        bad.area_ptr = 0; bad.region_ptr = 0; bad.event_desc = 0;
        errno = 0;
        check(uring_register(fdB, 32, &bad, 1) == -1 && errno == EOPNOTSUPP,
              "656: IMPORT EOPNOTSUPP");
        edesc.stats_offset = 64;
        errno = 0;
        zr = uring_register(fdB, 32, &ireg, 1);
        edesc.stats_offset = 4096;
        { int ze = errno;
          if (!(zr == -1 && ze == ERANGE))
              printf("656 diag ERANGE: ret=%ld errno=%d\n", zr, ze);
          check(zr == -1 && ze == ERANGE,
              "656: stats_offset in rqes ERANGE");
        }
        // valid registration
        check(uring_register(fdB, 32, &ireg, 1) == 0, "656: zcrx register ok");
        check(ireg.zcrx_id == 0 && ireg.rx_buf_len == 4096
              && ireg.offsets[0] == 0 && ireg.offsets[1] == 64
              && ireg.offsets[2] == 128 && areg.rq_area_token == 0,
              "656: zcrx writeback id/offsets/token");
        // ADD_AREA + ctrl ladder
        char *area2 = mmap(0, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        struct z_area_reg areg2; memset(&areg2, 0, sizeof(areg2));
        areg2.addr = (uint64_t)area2; areg2.len = 4096;
        struct z_ctrl ctrl; memset(&ctrl, 0, sizeof(ctrl));
        ctrl.zcrx_id = 0; ctrl.op = 3; ctrl.uni[0] = (uint64_t)&areg2;
        check(uring_register(fdB, 36, &ctrl, 0) == 0
              && areg2.rq_area_token == (1ULL << 48),
              "656: ADD_AREA token 1<<48");
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 9; ctrl.op = 0;
        errno = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == -1 && errno == ENXIO,
              "656: ctrl unknown id ENXIO");
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 0;
        errno = 0;
        check(uring_register(fdB, 36, &ctrl, 1) == -1 && errno == EINVAL,
              "656: ctrl nr_args EINVAL");
        ctrl.__resv[0] = 1; errno = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == -1 && errno == EFAULT,
              "656: ctrl resv EFAULT");
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 99;
        errno = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == -1 && errno == EOPNOTSUPP,
              "656: ctrl unknown op EOPNOTSUPP");
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 2;
        ctrl.uni[0] = 1; // ARM_EVENT COPY, not fired yet
        errno = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == -1 && errno == EINVAL,
              "656: ARM_EVENT unfired EINVAL");
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 1;
        errno = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == -1 && errno == EOPNOTSUPP,
              "656: EXPORT EOPNOTSUPP");

        // --- RECV_ZC over TCP loopback ---
        int tl = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in ta; memset(&ta, 0, sizeof(ta));
        ta.sin_family = AF_INET; ta.sin_port = htons(45701);
        ta.sin_addr.s_addr = htonl(INADDR_ANY);
        check(tl >= 0 && bind(tl, (struct sockaddr *)&ta, sizeof(ta)) == 0
              && listen(tl, 4) == 0, "656: tcp listen");
        int tc = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in td; memset(&td, 0, sizeof(td));
        td.sin_family = AF_INET; td.sin_port = htons(45701);
        td.sin_addr.s_addr = htonl(0x7f000001);
        check(tc >= 0 && connect(tc, (struct sockaddr *)&td, sizeof(td)) == 0,
              "656: tcp connect");
        int acc = accept(tl, 0, 0);
        check(acc >= 0, "656: tcp accept");
        check(write(tc, "hello-zcrx", 10) == 10, "656: tcp write 10");
        ct0 = rd32((char *)cqB + 4);
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0, 0, 0, 0xe00);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2; // MULTISHOT
        ((struct sqe *)sqesB)[(tB - 1) & 7].splice_fd_in = 0; // ifq 0
        check(uring_enter(fdB, 1, 0, 0) == 1, "656: RECV_ZC enter");
        check(cqe_ud(cqB, ct0) == 0xe00 && cqe_res(cqB, ct0) == 10
              && cqe_flags(cqB, ct0) == (2 | 0x8000)
              && *(uint64_t *)((char *)cqB + 32 + 16 * ((ct0 + 1) & 15)) == 0
              && memcmp(area, "hello-zcrx", 10) == 0,
              "656: RECV_ZC chunk0 big CQE off0 data");
        check(cqe_ud(cqB, ct0 + 2) == 0xeff0 && cqe_res(cqB, ct0 + 2) == 1,
              "656: COPY event notif");
        check(*(uint64_t *)(region + 4096) == 1
              && *(uint64_t *)(region + 4104) == 10,
              "656: copy stats 1/10");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        check(write(tc, "second!", 7) == 7, "656: tcp write 7");
        uring_enter(fdB, 0, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 2;
        check(cqe_res(cqB, ct0) == 7
              && *(uint64_t *)((char *)cqB + 32 + 16 * ((ct0 + 1) & 15)) == 4096
              && memcmp(area + 4096, "second!", 7) == 0,
              "656: RECV_ZC chunk1 niov1, no 2nd notif");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // re-arm COPY, third chunk lands in area 1
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 2;
        ctrl.uni[0] = 1;
        check(uring_register(fdB, 36, &ctrl, 0) == 0, "656: ARM_EVENT ok");
        check(write(tc, "third", 5) == 5, "656: tcp write 5");
        uring_enter(fdB, 0, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 3;
        check(cqe_res(cqB, ct0) == 5
              && *(uint64_t *)((char *)cqB + 32 + 16 * ((ct0 + 1) & 15)) == (1ULL << 48)
              && memcmp(area2, "third", 5) == 0
              && cqe_ud(cqB, ct0 + 2) == 0xeff0,
              "656: RECV_ZC chunk2 area1 + notif again");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // refill niov0+niov1 of area0, FLUSH_RQ, reuse niov0
        uint64_t *rqes = (uint64_t *)(region + 128);
        rqes[0] = 0; rqes[1] = 0; rqes[2] = 4096; rqes[3] = 0;
        wr32(region + 64, 2); // rq tail
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == 0
              && rd32(region + 0) == 2,
              "656: FLUSH_RQ head 2");
        check(write(tc, "fourth", 6) == 6, "656: tcp write 6");
        uring_enter(fdB, 0, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 2;
        check(cqe_res(cqB, ct0) == 6
              && *(uint64_t *)((char *)cqB + 32 + 16 * ((ct0 + 1) & 15)) == 0
              && memcmp(area, "fourth", 6) == 0,
              "656: RECV_ZC refilled niov0 reused");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // cancel the multishot
        tB = push_sqe(sqB, sqesB, tB, 14, -1, 0, 0xe00, 0, 0, 0xe01);
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 2;
        check(cqe_ud(cqB, ct0) == 0xe00 && cqe_res(cqB, ct0) == -ECANCELED
              && cqe_res(cqB, ct0 + 1) == 0,
              "656: RECV_ZC cancel ECANCELED");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // byte budget: len=5 over 10 bytes -> chunk + terminal 0
        check(write(tc, "0123456789", 10) == 10, "656: tcp write 10b");
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0, 5, 0, 0xe02);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 3;
        check(cqe_res(cqB, ct0) == 5 && cqe_flags(cqB, ct0) == (2 | 0x8000)
              && cqe_ud(cqB, ct0 + 2) == 0xe02 && cqe_res(cqB, ct0 + 2) == 0
              && cqe_flags(cqB, ct0 + 2) == 0,
              "656: RECV_ZC budget chunk+terminal");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // all 3 niovs out (fourth, third, budget) + data left -> ENOMEM
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0, 0, 0, 0xe03);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_ud(cqB, ct0) == 0xe03 && cqe_res(cqB, ct0) == -ENOMEM,
              "656: RECV_ZC no niov -ENOMEM terminal");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // refill everything, drain the remaining 5, then EOF
        rqes[4] = 0; rqes[5] = 0;
        rqes[6] = (1ULL << 48); rqes[7] = 0;
        rqes[8] = 4096; rqes[9] = 0;
        wr32(region + 64, 5);
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 0; ctrl.op = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == 0
              && rd32(region + 0) == 5,
              "656: FLUSH_RQ head 5");
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0, 0, 0, 0xe04);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 2;
        check(cqe_res(cqB, ct0) == 5
              && memcmp(area, "56789", 5) == 0,
              "656: RECV_ZC remaining bytes after refill");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        close(tc);
        uring_enter(fdB, 0, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_ud(cqB, ct0) == 0xe04 && cqe_res(cqB, ct0) == 0
              && cqe_flags(cqB, ct0) == 0,
              "656: RECV_ZC EOF terminal");
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // prep + substrate errors
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0, 0, 0, 0xe05);
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_res(cqB, ct0) == -EINVAL,
              "656: RECV_ZC w/o MULTISHOT -EINVAL");
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0x1000, 0, 0, 0xe06);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_res(cqB, ct0) == -EINVAL, "656: RECV_ZC addr!=0 -EINVAL");
        tB = push_sqe(sqB, sqesB, tB, 58, acc, 0, 0, 0, 0, 0xe07);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        ((struct sqe *)sqesB)[(tB - 1) & 7].splice_fd_in = 9;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_res(cqB, ct0) == -EINVAL, "656: RECV_ZC bad ifq -EINVAL");
        int mp2[2];
        check(pipe(mp2) == 0, "656: pipe");
        tB = push_sqe(sqB, sqesB, tB, 58, mp2[0], 0, 0, 0, 0, 0xe08);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_res(cqB, ct0) == -ENOTSOCK, "656: RECV_ZC pipe -ENOTSOCK");
        close(mp2[0]); close(mp2[1]);
        int sv2[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0, "656: socketpair");
        tB = push_sqe(sqB, sqesB, tB, 58, sv2[0], 0, 0, 0, 0, 0xe09);
        ((struct sqe *)sqesB)[(tB - 1) & 7].ioprio = 2;
        uring_enter(fdB, 1, 0, 0);
        ct0 = rd32((char *)cqB + 4) - 1;
        check(cqe_res(cqB, ct0) == -EPROTONOSUPPORT,
              "656: RECV_ZC unix -EPROTONOSUPPORT");
        close(sv2[0]); close(sv2[1]);
        wr32((char *)cqB + 0, rd32((char *)cqB + 4));
        // kernel-allocated region form: mmap_offset + mmap
        struct z_area_reg areg3; memset(&areg3, 0, sizeof(areg3));
        areg3.addr = (uint64_t)area2; areg3.len = 4096;
        struct z_region_desc rdesc2; memset(&rdesc2, 0, sizeof(rdesc2));
        rdesc2.size = 4096;
        struct z_ifq_reg ireg2; memset(&ireg2, 0, sizeof(ireg2));
        ireg2.rq_entries = 4; ireg2.flags = 2;
        ireg2.area_ptr = (uint64_t)&areg3;
        ireg2.region_ptr = (uint64_t)&rdesc2;
        check(uring_register(fdB, 32, &ireg2, 1) == 0 && ireg2.zcrx_id == 1
              && rdesc2.mmap_offset == (0x30000000ULL | (1ULL << 16)),
              "656: kernel region mmap_offset");
        void *rqm = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                         fdB, (off_t)rdesc2.mmap_offset);
        check(rqm != MAP_FAILED, "656: zcrx region mmap");
        memset(&ctrl, 0, sizeof(ctrl)); ctrl.zcrx_id = 1; ctrl.op = 0;
        check(uring_register(fdB, 36, &ctrl, 0) == 0,
              "656: FLUSH_RQ kernel region");
        errno = 0;
        check(mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fdB,
                   0x30000000) == MAP_FAILED && errno == EINVAL,
              "656: mmap user region EINVAL");
        close(acc); close(tl);
        close(fdB);
    }

    close(fd);
out:
    printf("urtest: %d failures\n", fails);
    return fails;
}
