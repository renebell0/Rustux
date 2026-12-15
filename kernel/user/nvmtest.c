// nvmtest — compiled NVMe pass-through ABI proof:
// NVME_IOCTL_ADMIN_CMD (0xC0484E41) on /dev/nvme0 (char 243) and
// NVME_IOCTL_IO_CMD (0xC0484E43) on /dev/nvme0n1 (block 259:0).
// Covers IDENTIFY controller + namespace, a READ through the I/O
// queue, Get Log Page / Get Features (incl. the CQE-DW0 `result`
// field), DSM deallocate + FLUSH through the I/O queue,
// NVME_IOCTL_ID / RESCAN / RESET, BLKZEROOUT, and the gate set
// (ENOTTY/EACCES/EINVAL/EFAULT). The legacy Rustux spellings
// 0x41B5/0x41B7 are checked too — they predate run-586 and stay
// accepted alongside the Linux numbers.
// Scratch sector for the destructive checks is lba 128 — inside
// the MBR gap (partition starts at lba 2048), never touched by
// blktest (lba 64) or the boot proofs.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

// _IOWR('N', 0x41, struct nvme_admin_cmd) / _IOWR('N', 0x43,
// struct nvme_passthru_cmd) from <linux/nvme_ioctl.h> — verified
// against the host header (gcc printout: 0xC0484E41/0xC0484E43).
#define NVME_IOCTL_ADMIN_CMD 0xC0484E41
#define NVME_IOCTL_IO_CMD    0xC0484E43
#define NVME_IOCTL_ID        0x4E40
#define NVME_IOCTL_RESET     0x4E44
#define NVME_IOCTL_RESCAN    0x4E46
#define NVME_IOCTL_ADMIN_CMD_LEGACY 0x41B5
#define NVME_IOCTL_IO_CMD_LEGACY    0x41B7
#define BLKZEROOUT 0x127F

struct nvme_passthru_cmd {
    unsigned char opcode;
    unsigned char flags;
    unsigned short rsvd1;
    unsigned int nsid;
    unsigned int cdw2;
    unsigned int cdw3;
    unsigned long long metadata;
    unsigned long long addr;
    unsigned int metadata_len;
    unsigned int data_len;
    unsigned int cdw10;
    unsigned int cdw11;
    unsigned int cdw12;
    unsigned int cdw13;
    unsigned int cdw14;
    unsigned int cdw15;
    unsigned int timeout_ms;
    unsigned int result;
};

static int fails;

static void say(const char *s) {
    if (write(1, s, strlen(s)) < 0) { /* ignore */ }
}

static void check(int ok, const char *what) {
    char buf[80];
    int n = snprintf(buf, sizeof(buf), "nvmtest: %-30s %s\n",
                     what, ok ? "ok" : "FAIL");
    say(buf);
    if (!ok) fails++;
}

static int pass(int fd, unsigned long req, struct nvme_passthru_cmd *c) {
    c->timeout_ms = 1000;
    return ioctl(fd, req, c);
}

int main(void) {
    struct nvme_passthru_cmd c;
    check(sizeof(struct nvme_passthru_cmd) == 72, "passthru cmd 72B");

    int fd = open("/dev/nvme0", O_RDWR);
    check(fd >= 0, "open /dev/nvme0");
    struct stat st;
    check(fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)
          && major(st.st_rdev) == 243 && minor(st.st_rdev) == 0,
          "fstat S_IFCHR 243:0");

    // IDENTIFY controller — opcode 0x06, nsid 0, CNS=1 in cdw10.
    unsigned char id[4096];
    memset(id, 0, sizeof(id));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.cdw10 = 1;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == 0, "IDENTIFY ctrl");
    check((id[0] | id[1] << 8) == 0x1b36, "vendor id 0x1b36");
    check(memcmp(id + 4, "nv0", 3) == 0, "serial nv0");

    // IDENTIFY namespace 1 — nsid 1, CNS=0.
    memset(id, 0, sizeof(id));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.nsid = 1;
    c.cdw10 = 0;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == 0, "IDENTIFY nsid 1");
    unsigned long long nsze;
    memcpy(&nsze, id, 8);
    check(nsze == 32768, "nsze 32768");

    // Same command through the block node — whole-disk only.
    int bd = open("/dev/nvme0n1", O_RDWR);
    check(bd >= 0, "open /dev/nvme0n1");
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.cdw10 = 1;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(bd, NVME_IOCTL_ADMIN_CMD, &c) == 0
          && memcmp(id + 4, "nv0", 3) == 0, "ADMIN_CMD on nvme0n1");

    // Legacy Rustux spelling 0x41B5 still works.
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.cdw10 = 1;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD_LEGACY, &c) == 0
          && (id[0] | id[1] << 8) == 0x1b36, "legacy ADMIN_CMD 0x41B5");

    // NVME_IOCTL_ID returns the namespace id as the positive
    // return value (Linux: force_successful_syscall_return).
    check(ioctl(bd, NVME_IOCTL_ID, 0) == 1, "NVME_IOCTL_ID nsid 1");
    check(ioctl(fd, NVME_IOCTL_ID, 0) == -1 && errno == ENOTTY,
          "ID on ctrl ENOTTY");

    // Get Log Page — error log (LID 1), 4096 bytes: cdw10 carries
    // LID|NUMDL<<16, cdw11 NUMDU (1024 dwords - 1 = 1023, all in
    // NUMDL; struct nvme_get_log_page_command, linux/nvme.h).
    memset(id, 0, sizeof(id));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x02;
    c.cdw10 = 1 | (1023u << 16);
    c.cdw11 = 0;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == 0, "GET LOG PAGE errlog");

    // Get Features — Number of Queues (FID 7). The value comes back
    // in the struct's `result` field (CQE DW0): low half = IO SQs,
    // high half = IO CQs allocated. We created 1+1.
    memset(&c, 0, sizeof(c));
    c.opcode = 0x0a;
    c.cdw10 = 7;
    c.data_len = 0;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == 0
          && (c.result & 0xffff) >= 1
          && ((c.result >> 16) & 0xffff) >= 1,
          "GET FEATURES nqueues result");

    // DSM deallocate (TRIM) through the I/O queue — one 16-byte
    // range {cattr 0, nlb 1, slba 128} at the scratch sector; cdw10
    // is nr-1, cdw11 bit 2 is the deallocate attribute. The kernel
    // forces the nsid from the block node, so the struct's nsid
    // stays 0 here on purpose.
    unsigned char dsm[16];
    memset(dsm, 0, sizeof(dsm));
    dsm[4] = 1;            // nlb = 1
    dsm[8] = 128;          // slba low byte = 128
    memset(&c, 0, sizeof(c));
    c.opcode = 0x09;
    c.addr = (unsigned long long)dsm;
    c.data_len = 16;
    c.cdw10 = 0;
    c.cdw11 = 4;
    check(pass(bd, NVME_IOCTL_IO_CMD, &c) == 0, "IO_CMD DSM deallocate");

    // FLUSH through the I/O queue — opcode 0x00, no data.
    memset(&c, 0, sizeof(c));
    c.opcode = 0x00;
    c.data_len = 0;
    check(pass(bd, NVME_IOCTL_IO_CMD, &c) == 0, "IO_CMD FLUSH");

    // RESCAN — re-identify + re-bind without resetting; the
    // namespace is still there afterwards.
    check(ioctl(fd, NVME_IOCTL_RESCAN, 0) == 0, "NVME_IOCTL_RESCAN");
    memset(id, 0, sizeof(id));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.nsid = 1;
    c.cdw10 = 0;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == 0, "IDENTIFY ns after rescan");
    memcpy(&nsze, id, 8);
    check(nsze == 32768, "nsze 32768 after rescan");

    // NVME_IOCTL_IO_CMD READ — opcode 0x02 on the ns node; lba 0,
    // one sector -> MBR signature at 510.
    unsigned char sec[512];
    memset(sec, 0, sizeof(sec));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x02;
    c.addr = (unsigned long long)sec;
    c.data_len = 512;
    c.cdw10 = 0;            // slba low
    c.cdw11 = 0;            // slba high
    c.cdw12 = 0;            // nlb-1 = 0 -> 1 block
    check(pass(bd, NVME_IOCTL_IO_CMD, &c) == 0
          && sec[510] == 0x55 && sec[511] == 0xaa,
          "IO_CMD READ MBR sig");

    // Gates: partition node, read-only fd, bad fields, wrong fd.
    int p1 = open("/dev/nvme0n1p1", O_RDWR);
    check(p1 >= 0, "open /dev/nvme0n1p1");
    check(pass(p1, NVME_IOCTL_ADMIN_CMD, &c) == -1
          && errno == ENOTTY, "partition node ENOTTY");
    close(p1);
    int ro = open("/dev/nvme0", O_RDONLY);
    check(ro >= 0, "open /dev/nvme0 O_RDONLY");
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.cdw10 = 1;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(ro, NVME_IOCTL_ADMIN_CMD, &c) == -1
          && errno == EACCES, "read-only fd EACCES");
    close(ro);
    c.data_len = 8192;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == -1
          && errno == EINVAL, "oversize data EINVAL");
    c.data_len = 4096;
    c.addr = 1;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == -1
          && errno == EFAULT, "bad addr EFAULT");
    c.addr = 0;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == -1
          && errno == EFAULT, "null addr EFAULT");
    c.data_len = 0;
    check(pass(fd, NVME_IOCTL_IO_CMD, &c) == -1
          && errno == ENOTTY, "IO_CMD on ctrl ENOTTY");
    int nf = open("/dev/null", O_RDWR);
    check(pass(nf, NVME_IOCTL_ADMIN_CMD, &c) == -1
          && errno == ENOTTY, "SG-less fd ENOTTY");
    close(nf);
    check(ioctl(fd, NVME_IOCTL_ADMIN_CMD, 0) == -1
          && errno == EFAULT, "null cmd EFAULT");

    // RESET — last destructive step: the full disable -> enable
    // cycle with the I/O pair re-created. The datapath must come
    // back: IDENTIFY + a READ through the re-created queues.
    check(ioctl(fd, NVME_IOCTL_RESET, 0) == 0, "NVME_IOCTL_RESET");
    memset(id, 0, sizeof(id));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x06;
    c.cdw10 = 1;
    c.addr = (unsigned long long)id;
    c.data_len = 4096;
    check(pass(fd, NVME_IOCTL_ADMIN_CMD, &c) == 0
          && (id[0] | id[1] << 8) == 0x1b36, "IDENTIFY ctrl after reset");
    memset(sec, 0, sizeof(sec));
    memset(&c, 0, sizeof(c));
    c.opcode = 0x02;
    c.addr = (unsigned long long)sec;
    c.data_len = 512;
    c.cdw10 = 0;
    c.cdw11 = 0;
    c.cdw12 = 0;
    check(pass(bd, NVME_IOCTL_IO_CMD, &c) == 0
          && sec[510] == 0x55 && sec[511] == 0xaa,
          "IO_CMD READ after reset");

    // BLKZEROOUT (0x127F) on the scratch sector lba 128: write a
    // pattern, zero the sector, verify it reads back all zeros,
    // restore the original bytes.
    unsigned long long zr[2] = {128ULL * 512, 512};
    unsigned char zpat[512], zback[512], zorig[512];
    memset(zpat, 0x5a, sizeof(zpat));
    check(pread(bd, zorig, 512, 128 * 512) == 512, "zeroout pread orig");
    check(pwrite(bd, zpat, 512, 128 * 512) == 512, "zeroout pwrite pat");
    check(ioctl(bd, BLKZEROOUT, zr) == 0, "BLKZEROOUT lba128");
    check(pread(bd, zback, 512, 128 * 512) == 512, "zeroout pread back");
    int allzero = 1;
    for (int k = 0; k < 512; k++)
        if (zback[k] != 0) allzero = 0;
    check(allzero, "zeroout reads back zeros");
    check(pwrite(bd, zorig, 512, 128 * 512) == 512, "zeroout restore");

    char b[40];
    int n = snprintf(b, sizeof(b), "nvmtest: %d failures\n", fails);
    say(b);
    return fails;
}
