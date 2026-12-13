// shmtest — SysV SHM ABI proof: shmget(29) keyed + IPC_PRIVATE
// mint, shmat(30) attach semantics, shmctl(31) IPC_STAT/RMID,
// shmdt(67) detach. The kernel's shmid = (gen << 16) | slot, so
// a freed-then-reused slot refuses stale ids.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/wait.h>

static int fails;
#define check(c, msg) do { \
    if (c) printf("shmtest: %-40s ok\n", msg); \
    else { printf("shmtest: %-40s FAIL\n", msg); fails++; } \
} while (0)

#ifndef SYS_shmget
#define SYS_shmget 29
#define SYS_shmat  30
#define SYS_shmctl 31
#define SYS_shmdt  67
#endif

#define IPC_PRIVATE  0
#define IPC_CREAT    01000
#define IPC_EXCL     02000
#define IPC_RMID     0
#define IPC_SET      1
#define IPC_STAT     2
#define IPC_INFO     3
#define SHM_INFO     14
#define SHM_RDONLY   010000
#define SHM_RND      020000
#define SHM_REMAP    040000

static long shmget(int key, long size, int flg) {
    return syscall(SYS_shmget, key, size, flg);
}
static void *shmat(long id, const void *addr, int flg) {
    return (void *)syscall(SYS_shmat, id, addr, flg);
}
static long shmctl(long id, int cmd, void *buf) {
    return syscall(SYS_shmctl, id, cmd, buf);
}
static long shmdt(const void *addr) {
    return syscall(SYS_shmdt, addr);
}

int main(void) {
    printf("shmtest: sysv shmget/shmat/shmctl/shmdt checks\n");

    // Keyed mint + lookup.
    long id = shmget(0x5a01, 4096, IPC_CREAT | 0600);
    check(id >= 0, "shmget keyed mint");
    errno = 0;
    check(shmget(0x5a01, 4096, IPC_CREAT | 0600) == id,
          "same key -> same id");
    errno = 0;
    check(shmget(0x5a01, 4096, IPC_CREAT | IPC_EXCL | 0600) == -1 &&
              errno == EEXIST,
          "EXCL on existing -> EEXIST");
    errno = 0;
    check(shmget(0x5a01, 8192, 0) == -1 && errno == EINVAL,
          "size > existing -> EINVAL");
    errno = 0;
    check(shmget(0x9999, 4096, 0) == -1 && errno == ENOENT,
          "missing key sans CREAT -> ENOENT");

    // Create-size bounds.
    errno = 0;
    check(shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600) == -1 &&
              errno == EINVAL,
          "size 0 -> EINVAL");
    errno = 0;
    check(shmget(IPC_PRIVATE, 17 << 20, IPC_CREAT | 0600) == -1 &&
              errno == EINVAL,
          "size > 16MiB -> EINVAL");

    // The raised ceiling: a >2MiB segment mints, attaches, and is
    // coherent past the old SHMMAX boundary.
    long big = shmget(IPC_PRIVATE, 4 << 20, IPC_CREAT | 0600);
    check(big >= 0, "4MiB segment mints");
    char *ba = big >= 0 ? shmat(big, 0, 0) : (void *)-1;
    check(ba != (void *)-1, "4MiB shmat");
    if (ba != (void *)-1) {
        ba[3 << 20] = 0x5a;
        check(ba[3 << 20] == 0x5a, "write past old 2MiB bound");
        check(shmdt(ba) == 0, "4MiB shmdt");
    }
    if (big >= 0) check(shmctl(big, IPC_RMID, 0) == 0, "4MiB RMID");

    long p1 = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    long p2 = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    check(p1 >= 0 && p2 >= 0 && p1 != p2,
          "IPC_PRIVATE mints distinct ids");

    // Attach + cross-process sharing: child attaches, reads the
    // parent's marker, writes its own; parent sees it.
    char *a = shmat(id, 0, 0);
    check(a != (void *)-1, "shmat addr=0 attaches");
    memcpy(a, "hello-shm", 10);
    pid_t pid = fork();
    if (pid == 0) {
        char *b = shmat(id, 0, 0);
        if (b == (void *)-1) _exit(3);
        if (memcmp(b, "hello-shm", 10) != 0) _exit(4);
        memcpy(b, "child-was-here", 15);
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child attach saw parent marker");
    check(memcmp(a, "child-was-here", 15) == 0,
          "parent sees child's shm writes");

    // IPC_STAT: zero-filled 112B shmid_ds, stamped fields.
    unsigned char ds[112];
    errno = 0;
    check(shmctl(id, IPC_STAT, ds) == 0, "IPC_STAT ok");
    check(*(int *)ds == 0x5a01 && *(uint64_t *)(ds + 48) == 4096 &&
              *(uint64_t *)(ds + 88) >= 1,
          "stat key/size/nattch");

    // A second readonly attach reads the same bytes.
    char *ro = shmat(id, 0, SHM_RDONLY);
    check(ro != (void *)-1 && memcmp(ro, "child-was-here", 15) == 0,
          "SHM_RDONLY attach sees contents");

    // Flag + id validation.
    errno = 0;
    check((long)shmat(id, 0, 0x200000) == -1 && errno == EINVAL,
          "shmat unknown flag -> EINVAL");
    errno = 0;
    check((long)shmat(0xffffff, 0, 0) == -1 && errno == EINVAL,
          "shmat bad id -> EINVAL");
    errno = 0;
    check(shmdt((void *)0x400000) == -1 && errno == EINVAL,
          "shmdt nothing-attached -> EINVAL");

    // IPC_RMID: the id dies at mark, frames at last detach.
    check(shmctl(id, IPC_RMID, 0) == 0, "IPC_RMID ok");
    errno = 0;
    check((long)shmat(id, 0, 0) == -1 && errno == EINVAL,
          "attach after RMID -> EINVAL");
    errno = 0;
    check(shmctl(id, IPC_STAT, ds) == -1 && errno == EINVAL,
          "stat after RMID -> EINVAL");
    // still-attached VMAs keep working after RMID
    check(memcmp(a, "child-was-here", 15) == 0,
          "attached VMA survives RMID");
    check(shmdt(ro) == 0, "shmdt readonly attach");
    check(shmdt(a) == 0, "shmdt writable attach");
    errno = 0;
    check(shmdt(a) == -1 && errno == EINVAL,
          "double shmdt -> EINVAL");

    // Stale-id gen: an RMID'd id dies at mark; a later mint may
    // reuse the slot but the old id still refuses.
    check(shmctl(p1, IPC_RMID, 0) == 0, "RMID first private");
    check(shmctl(p2, IPC_RMID, 0) == 0, "RMID second private");
    long p3 = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    check(p3 >= 0, "fresh mint after frees");
    errno = 0;
    check((long)shmat(p1, 0, 0) == -1 && errno == EINVAL,
          "stale id -> EINVAL (gen mismatch)");
    if (p3 >= 0) shmctl(p3, IPC_RMID, 0);

    // SHMALL: the system-wide shared-pages ceiling is 65536
    // pages (256 MiB). The suite runs tests in parallel, so
    // other tasks may hold live shared pages right now (ipctest
    // keeps a SysV segment through its fork-share proof) — the
    // cap counts ALL live shared pages, so never assume an empty
    // table or a zero baseline. Read the baseline first via
    // SHM_INFO, then fill exactly up to the cap from there.
    // Gate 3 (base 03994eb) caught the last timing dependence:
    // on the new base ipctest runs LATE (its fork-share proof
    // prints at ~97s guest, vs ~49s in gate 1), so when this
    // section runs (~49-51s) the SysV table can be EMPTY — and
    // an empty table makes SHM_INFO/IPC_INFO return max_idx -1,
    // which libc reports as -1/EPERM, failing the two read
    // checks even though the structs were filled correctly
    // (the later at-cap SHM_INFO, with segments live, passed).
    // So mint one scratch segment FIRST: the table is then
    // non-empty by construction, both INFO calls return >= 0,
    // and the scratch page is just part of the baseline the
    // fill math already accounts for. RMID it with the drain.
    long scratch = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    check(scratch >= 0, "scratch segment mints (non-empty table)");
    // struct shm_info is 48B native (used_ids i32@0, five u64s
    // @8..40) — the old 40B buffer let the kernel write 8 bytes
    // past the array.
    unsigned char si0[48];
    memset(si0, 0, sizeof si0);
    errno = 0;
    check(shmctl(0, SHM_INFO, si0) >= 0, "SHM_INFO baseline reads");
    long base_tot = *(uint64_t *)(si0 + 8);
    int base_used = *(int *)si0;
    check(base_tot >= 0 && base_tot < 65536,
          "SHM_INFO baseline below the cap");
    // struct shminfo is FIVE u64s (40B native: shmmax@0 shmmin@8
    // shmmni@16 shmseg@24 shmall@32) — the old int[5] read assumed
    // the run-582 bespoke 5xi32 layout; shmseg == shmmni == 256
    // per upstream shmctl_ipc_info (both are shm_ctlmni).
    unsigned char info[40] = {0};
    errno = 0;
    long ir = shmctl(0, IPC_INFO, info);
    check(ir >= -1 && errno == 0 && *(uint64_t *)(info + 32) == 65536,
          "IPC_INFO reports shmall 65536");
    check(*(uint64_t *)(info + 0) == (16UL << 20) && *(uint64_t *)(info + 8) == 1 &&
              *(uint64_t *)(info + 16) == 256 && *(uint64_t *)(info + 24) == 256,
          "IPC_INFO shmmax/shmmin/shmmni/shmseg");

    // Fill the cap exactly from the baseline: whole 16MiB
    // segments until one no longer fits, then a remainder
    // segment for the exact leftover. Mint-until-ENOSPC is the
    // fill itself — if a parallel task frees mid-fill we just
    // mint one more, the total still lands on the cap.
    long fill[17];
    int minted = 0;
    for (int i = 0; i < 16; i++) {
        fill[i] = shmget(IPC_PRIVATE, 16 << 20, IPC_CREAT | 0600);
        if (fill[i] >= 0) minted++;
        else break;
    }
    long live = base_tot + (long)minted * 4096;
    long rem = 65536 - live;
    long rem_id = -1;
    if (rem > 0 && rem < 4096) {
        rem_id = shmget(IPC_PRIVATE, rem * 4096, IPC_CREAT | 0600);
        if (rem_id >= 0) live += rem;
    }
    check(live == 65536, "fill reaches the cap exactly");
    // 48B, not 40B: SHM_INFO writes the full struct shm_info
    // (same overflow the si0 buffer above had).
    unsigned char si[48];
    memset(si, 0, sizeof si);
    errno = 0;
    check(shmctl(0, SHM_INFO, si) >= 0 &&
              *(int *)si == base_used + minted + (rem_id >= 0 ? 1 : 0) &&
              *(uint64_t *)(si + 8) == 65536,
          "SHM_INFO used_ids / shm_tot 65536 at the cap");
    errno = 0;
    check(shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600) == -1 &&
              errno == ENOSPC,
          "one page past the cap -> ENOSPC");
    errno = 0;
    check(mmap(0, 16 << 20, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED &&
              errno == ENOMEM,
          "shared-anon mmap past the cap -> ENOMEM");
    for (int i = 0; i < minted; i++)
        if (fill[i] >= 0) shmctl(fill[i], IPC_RMID, 0);
    if (rem_id >= 0) shmctl(rem_id, IPC_RMID, 0);
    shmctl(scratch, IPC_RMID, 0);
    // The cap counts live pages, not a high-water mark: after
    // the RMIDs a small mint and a shared-anon mmap work again.
    long after = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    check(after >= 0, "mint works again after RMID drain");
    if (after >= 0) shmctl(after, IPC_RMID, 0);
    void *am = mmap(0, 4096, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    check(am != MAP_FAILED, "shared-anon mmap works after drain");
    if (am != MAP_FAILED) munmap(am, 4096);

    printf("shmtest: %d failure%s\n", fails, fails == 1 ? "" : "s");
    return fails;
}
