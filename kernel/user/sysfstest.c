// sysfstest — /sys virtual filesystem (run-567): kernel/block/class/net/
// devices/cpu leaves, enumeration, modes, errors, mounts, statfs, and the
// sysfs(2) registry. Cross-checks /sys/block against /proc/partitions and
// /sys/class/net statistics against /proc/net/dev.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/mount.h>
#include <stdint.h>

#define SYSFS_MAGIC 0x62656572L

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        dprintf(2, "FAIL: %s\n", what);
        fails++;
    }
}

static long sysfs3(long op, long a2, long a3) {
    return syscall(139, op, a2, a3);
}

static int read_file(const char *path, char *buf, int cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return n;
}

/* Strip one trailing '\n' in place; returns 1 if the string is now empty. */
static void strip_nl(char *s) {
    size_t n = strlen(s);
    if (n && s[n - 1] == '\n') s[n - 1] = 0;
}

static int parse_u64(const char *s, unsigned long long *out) {
    char *end;
    if (!s || !*s) return 0;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || end == s) return 0;
    if (*end == '\n') end++;
    if (*end) return 0;
    *out = v;
    return 1;
}

static int parse_hex(const char *s, unsigned long *out) {
    char *end;
    if (!s || strncmp(s, "0x", 2) != 0) return 0;
    errno = 0;
    unsigned long v = strtoul(s, &end, 16);
    if (errno || end == s + 2) return 0;
    if (*end == '\n') end++;
    if (*end) return 0;
    *out = v;
    return 1;
}

static int is_mac(const char *s) {
    if (strlen(s) != 18 || s[17] != '\n') return 0;
    for (int i = 0; i < 17; i++) {
        if (i == 2 || i == 5 || i == 8 || i == 11 || i == 14) {
            if (s[i] != ':') return 0;
        } else if (!((s[i] >= '0' && s[i] <= '9')
                     || (s[i] >= 'a' && s[i] <= 'f')
                     || (s[i] >= 'A' && s[i] <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

/* Collect directory entry names (excluding . and ..). Returns count or -1. */
static int dir_names(const char *path, char names[][32], int cap) {
    DIR *d = opendir(path);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (n < cap) {
            strncpy(names[n], e->d_name, 31);
            names[n][31] = 0;
        }
        n++;
    }
    closedir(d);
    return n;
}

static int has_name(char names[][32], int n, const char *want) {
    for (int i = 0; i < n; i++)
        if (strcmp(names[i], want) == 0) return 1;
    return 0;
}

/* /proc/mounts: source target fstype opts */
static int has_mount(const char *src, const char *tgt, const char *fst,
                     const char *opts) {
    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return 0;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char s[64], t[64], fs[64], o[64];
        if (sscanf(line, "%63s %63s %63s %63s", s, t, fs, o) == 4
            && strcmp(s, src) == 0 && strcmp(t, tgt) == 0
            && strcmp(fs, fst) == 0
            && strncmp(o, opts, strlen(opts)) == 0
            && (o[strlen(opts)] == 0 || o[strlen(opts)] == ','))
            found = 1;
    }
    fclose(f);
    return found;
}

static int has_fstype(const char *fst) {
    FILE *f = fopen("/proc/filesystems", "r");
    if (!f) return 0;
    char line[128];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "nodev\t", 6) == 0) p += 6;
        strip_nl(p);
        if (strcmp(p, fst) == 0) found = 1;
    }
    fclose(f);
    return found;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char buf[1024];
    char name[64];
    unsigned long v;
    unsigned long long u;

    // ---- sysfs(2) registry --------------------------------------
    check(sysfs3(3, 0, 0) == 7, "sysfs count is 7");
    memset(name, 0, sizeof(name));
    check(sysfs3(2, 5, (long)name) == 0 && strcmp(name, "ramfs") == 0,
          "sysfs index 5 is ramfs");
    memset(name, 0, sizeof(name));
    check(sysfs3(2, 6, (long)name) == 0 && strcmp(name, "sysfs") == 0,
          "sysfs index 6 is sysfs");
    check(sysfs3(1, (long)"sysfs", 0) == 6, "sysfs name sysfs -> 6");
    check(sysfs3(1, (long)"ramfs", 0) == 5, "sysfs name ramfs -> 5");
    check(sysfs3(1, (long)"proc", 0) == 2, "sysfs name proc -> 2");
    errno = 0;
    check(sysfs3(2, 7, (long)name) == -1 && errno == EINVAL,
          "sysfs index 7 EINVAL");
    errno = 0;
    check(sysfs3(1, (long)"bogusfs", 0) == -1 && errno == EINVAL,
          "sysfs bogus name EINVAL");

    // ---- /sys/kernel --------------------------------------------
    check(read_file("/sys/kernel/ostype", buf, sizeof(buf)) > 0
          && strcmp(buf, "Rustux\n") == 0, "kernel ostype Rustux");
    check(read_file("/sys/kernel/osrelease", buf, sizeof(buf)) > 0
          && strcmp(buf, "0.1.0\n") == 0, "kernel osrelease 0.1.0");
    check(read_file("/sys/kernel/version", buf, sizeof(buf)) > 0
          && strcmp(buf, "rustux kernel\n") == 0, "kernel version");
    check(read_file("/sys/kernel/uevent_seqnum", buf, sizeof(buf)) > 0
          && strcmp(buf, "0\n") == 0, "kernel uevent_seqnum 0");

    // ---- /sys/class/net -----------------------------------------
    check(read_file("/sys/class/net/lo/address", buf, sizeof(buf)) > 0
          && strcmp(buf, "00:00:00:00:00:00\n") == 0, "lo address zero mac");
    check(read_file("/sys/class/net/lo/mtu", buf, sizeof(buf)) > 0
          && strcmp(buf, "65536\n") == 0, "lo mtu 65536");
    check(read_file("/sys/class/net/lo/type", buf, sizeof(buf)) > 0
          && strcmp(buf, "772\n") == 0, "lo type 772");
    check(read_file("/sys/class/net/lo/flags", buf, sizeof(buf)) > 0
          && strcmp(buf, "0x10049\n") == 0, "lo flags 0x10049");
    check(read_file("/sys/class/net/lo/ifindex", buf, sizeof(buf)) > 0
          && strcmp(buf, "1\n") == 0, "lo ifindex 1");
    check(read_file("/sys/class/net/lo/operstate", buf, sizeof(buf)) > 0
          && strcmp(buf, "up\n") == 0, "lo operstate up");
    check(read_file("/sys/class/net/eth0/address", buf, sizeof(buf)) > 0
          && is_mac(buf), "eth0 address is a mac");
    check(read_file("/sys/class/net/eth0/mtu", buf, sizeof(buf)) > 0
          && strcmp(buf, "1500\n") == 0, "eth0 mtu 1500");
    check(read_file("/sys/class/net/eth0/type", buf, sizeof(buf)) > 0
          && strcmp(buf, "1\n") == 0, "eth0 type 1");
    check(read_file("/sys/class/net/eth0/flags", buf, sizeof(buf)) > 0
          && strcmp(buf, "0x11043\n") == 0, "eth0 flags 0x11043");
    check(read_file("/sys/class/net/eth0/ifindex", buf, sizeof(buf)) > 0
          && strcmp(buf, "2\n") == 0, "eth0 ifindex 2");
    check(read_file("/sys/class/net/eth0/operstate", buf, sizeof(buf)) > 0
          && strcmp(buf, "up\n") == 0, "eth0 operstate up");
    // statistics parse as counters; cross-check against /proc/net/dev
    // (proc read first: sysfs counters only grow, so sysfs >= proc).
    unsigned long long prx = 0, ptx = 0;
    FILE *nd = fopen("/proc/net/dev", "r");
    if (nd) {
        char line[512];
        while (fgets(line, sizeof(line), nd)) {
            char *colon = strchr(line, ':');
            if (!colon) continue;
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (strncmp(p, "eth0", 4) != 0 || p[4] != ':') continue;
            unsigned long long rb, rp, tb, tp;
            if (sscanf(colon + 1, "%llu %llu %*u %*u %*u %*u %*u %*u %llu %llu",
                       &rb, &rp, &tb, &tp) == 4) {
                prx = rb;
                ptx = tb;
                (void)rp;
                (void)tp;
            }
        }
        fclose(nd);
    }
    const char *stats[4] = { "rx_bytes", "rx_packets", "tx_bytes",
                             "tx_packets" };
    for (int i = 0; i < 4; i++) {
        char path[128];
        snprintf(path, sizeof(path), "/sys/class/net/eth0/statistics/%s",
                 stats[i]);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_u64(buf, &u),
              "eth0 statistic parses");
    }
    check(read_file("/sys/class/net/eth0/statistics/rx_bytes", buf,
                    sizeof(buf)) > 0
          && parse_u64(buf, &u) && u >= prx, "eth0 rx_bytes >= proc/net/dev");
    check(read_file("/sys/class/net/eth0/statistics/tx_bytes", buf,
                    sizeof(buf)) > 0
          && parse_u64(buf, &u) && u >= ptx, "eth0 tx_bytes >= proc/net/dev");

    // ---- /sys/devices/system/cpu --------------------------------
    check(read_file("/sys/devices/system/cpu/online", buf, sizeof(buf)) > 0,
          "cpu online readable");
    int ncpu = 0;
    if (buf[0] == '0' && buf[1] == '-') {
        ncpu = atoi(buf + 2) + 1;
        check(ncpu >= 2, "cpu online is a range");
    } else {
        strip_nl(buf);
        check(strcmp(buf, "0") == 0, "cpu online is 0");
        ncpu = 1;
    }
    check(read_file("/sys/devices/system/cpu/possible", buf, sizeof(buf)) > 0,
          "cpu possible readable");
    {
        char on[64];
        check(read_file("/sys/devices/system/cpu/online", on, sizeof(on)) > 0
              && strcmp(on, buf) == 0, "cpu possible == online");
    }
    char cpu_names[16][32];
    int ncpu_dirs = 0;
    {
        int n = dir_names("/sys/devices/system/cpu", cpu_names, 16);
        check(n >= 3, "cpu dir lists online/possible/cpuN");
        for (int i = 0; i < n && i < 16; i++)
            if (strncmp(cpu_names[i], "cpu", 3) == 0) ncpu_dirs++;
        check(ncpu_dirs == ncpu, "cpuN dir count matches online");
        check(has_name(cpu_names, n < 16 ? n : 16, "online")
              && has_name(cpu_names, n < 16 ? n : 16, "possible"),
              "cpu dir has online+possible");
    }
    for (int i = 0; i < ncpu; i++) {
        char path[128];
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online",
                 i);
        check(read_file(path, buf, sizeof(buf)) > 0
              && strcmp(buf, "1\n") == 0, "cpuN online is 1");
    }

    // ---- /sys/devices/pci0000:00 ---------------------------------
    char pci_names[64][32];
    int npci = dir_names("/sys/devices/pci0000:00", pci_names, 64);
    check(npci >= 1, "pci0000:00 has at least one device");
    int saw_8086 = 0, saw_host = 0;
    for (int i = 0; i < npci && i < 64; i++) {
        char base[128];
        snprintf(base, sizeof(base), "/sys/devices/pci0000:00/%s",
                 pci_names[i]);
        // BDF name shape 0000:bb:ss.f
        check(strlen(pci_names[i]) == 12 && pci_names[i][4] == ':'
              && pci_names[i][7] == ':' && pci_names[i][10] == '.',
              "pci dir name is a BDF");
        char path[160];
        snprintf(path, sizeof(path), "%s/vendor", base);
        int okv = read_file(path, buf, sizeof(buf)) > 0
                  && parse_hex(buf, &v);
        check(okv, "pci vendor parses");
        if (okv && v == 0x8086) saw_8086 = 1;
        if (strcmp(pci_names[i], "0000:00:00.0") == 0 && okv && v == 0x8086)
            saw_host = 1;
        snprintf(path, sizeof(path), "%s/device", base);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_hex(buf, &v),
              "pci device parses");
        snprintf(path, sizeof(path), "%s/class", base);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_hex(buf, &v),
              "pci class parses");
        snprintf(path, sizeof(path), "%s/revision", base);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_hex(buf, &v),
              "pci revision parses");
        snprintf(path, sizeof(path), "%s/subsystem_vendor", base);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_hex(buf, &v),
              "pci subsystem_vendor parses");
        snprintf(path, sizeof(path), "%s/subsystem_device", base);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_hex(buf, &v),
              "pci subsystem_device parses");
        snprintf(path, sizeof(path), "%s/irq", base);
        check(read_file(path, buf, sizeof(buf)) > 0 && parse_u64(buf, &u),
              "pci irq parses");
        snprintf(path, sizeof(path), "%s/enable", base);
        check(read_file(path, buf, sizeof(buf)) > 0
              && (strcmp(buf, "0\n") == 0 || strcmp(buf, "1\n") == 0),
              "pci enable is 0 or 1");
    }
    check(saw_8086, "at least one 8086 pci device");
    check(saw_host, "host bridge 0000:00:00.0 is 8086");
    // bus/pci/devices mirrors pci0000:00
    {
        char bus_names[64][32];
        int nbus = dir_names("/sys/bus/pci/devices", bus_names, 64);
        check(nbus == npci, "bus/pci/devices count matches pci0000:00");
        int same = nbus == npci;
        for (int i = 0; i < npci && i < 64 && same; i++)
            same = has_name(bus_names, nbus < 64 ? nbus : 64, pci_names[i]);
        check(same, "bus/pci/devices names match pci0000:00");
    }

    // ---- /sys/block vs /proc/partitions --------------------------
    // Parse /proc/partitions rows first (major minor blocks name).
    struct prow { char nm[32]; unsigned long long blocks; };
    struct prow prows[64];
    int nprows = 0;
    {
        FILE *f = fopen("/proc/partitions", "r");
        if (f) {
            char line[256];
            while (fgets(line, sizeof(line), f) && nprows < 64) {
                unsigned long long blk;
                char nm[32];
                int maj, min;
                if (sscanf(line, "%d %d %llu %31s", &maj, &min, &blk, nm) == 4
                    && maj != 0) {
                    strncpy(prows[nprows].nm, nm, 31);
                    prows[nprows].nm[31] = 0;
                    prows[nprows].blocks = blk;
                    nprows++;
                }
            }
            fclose(f);
        }
    }
    check(nprows >= 1, "partitions has rows");
    char blk_names[32][32];
    int nblk = dir_names("/sys/block", blk_names, 32);
    check(nblk >= 1, "block has at least one device");
    // class/block mirrors block
    {
        char cb_names[32][32];
        int ncb = dir_names("/sys/class/block", cb_names, 32);
        check(ncb == nblk, "class/block count matches block");
        int same = ncb == nblk;
        for (int i = 0; i < nblk && i < 32 && same; i++)
            same = has_name(cb_names, ncb < 32 ? ncb : 32, blk_names[i]);
        check(same, "class/block names match block");
    }
    for (int i = 0; i < nblk && i < 32; i++) {
        char base[128], path[160];
        snprintf(base, sizeof(base), "/sys/block/%s", blk_names[i]);
        // dev "M:m"
        snprintf(path, sizeof(path), "%s/dev", base);
        unsigned maj = 0, min = 0;
        int okd = read_file(path, buf, sizeof(buf)) > 0
                  && sscanf(buf, "%u:%u", &maj, &min) == 2;
        check(okd, "block dev parses M:m");
        // size sectors > 0, matches partitions #blocks (KiB)
        snprintf(path, sizeof(path), "%s/size", base);
        int oks = read_file(path, buf, sizeof(buf)) > 0
                  && parse_u64(buf, &u) && u > 0;
        check(oks, "block size parses and > 0");
        if (oks) {
            int found = 0;
            for (int j = 0; j < nprows; j++)
                if (strcmp(prows[j].nm, blk_names[i]) == 0) {
                    found = 1;
                    check(prows[j].blocks == u / 2,
                          "block size matches partitions");
                }
            check(found, "block dev appears in partitions");
        }
        snprintf(path, sizeof(path), "%s/removable", base);
        check(read_file(path, buf, sizeof(buf)) > 0
              && (strcmp(buf, "0\n") == 0 || strcmp(buf, "1\n") == 0),
              "block removable is 0 or 1");
        snprintf(path, sizeof(path), "%s/ro", base);
        check(read_file(path, buf, sizeof(buf)) > 0
              && (strcmp(buf, "0\n") == 0 || strcmp(buf, "1\n") == 0),
              "block ro is 0 or 1");
        // partitions of this device, if any
        char part_names[16][32];
        int npart = dir_names(base, part_names, 16);
        for (int k = 0; k < npart && k < 16; k++) {
            if (strcmp(part_names[k], "dev") == 0
                || strcmp(part_names[k], "size") == 0
                || strcmp(part_names[k], "removable") == 0
                || strcmp(part_names[k], "ro") == 0)
                continue;
            char pbase[160], ppath[192];
            snprintf(pbase, sizeof(pbase), "%s/%s", base, part_names[k]);
            snprintf(ppath, sizeof(ppath), "%s/size", pbase);
            int okp = read_file(ppath, buf, sizeof(buf)) > 0
                      && parse_u64(buf, &u) && u > 0;
            check(okp, "partition size parses and > 0");
            unsigned long long psz = u;
            if (okp) {
                int found = 0;
                for (int j = 0; j < nprows; j++)
                    if (strcmp(prows[j].nm, part_names[k]) == 0) {
                        found = 1;
                        check(prows[j].blocks == u / 2,
                              "partition size matches partitions");
                    }
                check(found, "partition appears in partitions");
            }
            snprintf(ppath, sizeof(ppath), "%s/dev", pbase);
            check(read_file(ppath, buf, sizeof(buf)) > 0
                  && sscanf(buf, "%u:%u", &maj, &min) == 2,
                  "partition dev parses M:m");
            // class/block twin serves the same partition leaf
            snprintf(ppath, sizeof(ppath), "/sys/class/block/%s/%s/size",
                     blk_names[i], part_names[k]);
            check(read_file(ppath, buf, sizeof(buf)) > 0
                  && parse_u64(buf, &u) && u == psz,
                  "class/block partition size matches block");
        }
    }
    // every partitions disk row appears in /sys/block
    for (int j = 0; j < nprows; j++) {
        int is_part = 0;
        for (int i = 0; i < nblk && i < 32; i++)
            if (strncmp(prows[j].nm, blk_names[i], strlen(blk_names[i])) == 0
                && strlen(prows[j].nm) > strlen(blk_names[i]))
                is_part = 1;
        if (!is_part)
            check(has_name(blk_names, nblk < 32 ? nblk : 32, prows[j].nm),
                  "partitions disk row appears in block");
    }

    // ---- root getdents, modes, errors ----------------------------
    {
        char top[16][32];
        int n = dir_names("/sys", top, 16);
        check(n == 5, "sys root lists five top dirs");
        check(has_name(top, n < 16 ? n : 16, "kernel")
              && has_name(top, n < 16 ? n : 16, "block")
              && has_name(top, n < 16 ? n : 16, "class")
              && has_name(top, n < 16 ? n : 16, "devices")
              && has_name(top, n < 16 ? n : 16, "bus"),
              "sys root has kernel/block/class/devices/bus");
    }
    {
        struct stat st;
        check(stat("/sys/kernel/ostype", &st) == 0 && S_ISREG(st.st_mode)
              && (st.st_mode & 0777) == 0444, "ostype mode 0444 regular");
        check(stat("/sys", &st) == 0 && S_ISDIR(st.st_mode)
              && (st.st_mode & 0777) == 0755, "sys dir mode 0755");
        char first[160];
        snprintf(first, sizeof(first), "/sys/block/%s", blk_names[0]);
        check(stat(first, &st) == 0 && S_ISDIR(st.st_mode)
              && (st.st_mode & 0777) == 0755, "block dev dir mode 0755");
    }
    errno = 0;
    check(open("/sys/kernel/nope", O_RDONLY) < 0 && errno == ENOENT,
          "missing sys leaf ENOENT");
    errno = 0;
    check(open("/sys/block/nope/dev", O_RDONLY) < 0 && errno == ENOENT,
          "missing block dev ENOENT");
    errno = 0;
    check(open("/sys/devices/system/cpu/cpu99/online", O_RDONLY) < 0
          && errno == ENOENT, "cpu99 ENOENT");
    errno = 0;
    check(open("/sys/devices/pci0000:00/0000:ff:ff.7/vendor", O_RDONLY) < 0
          && errno == ENOENT, "pci ff:ff.7 ENOENT");
    errno = 0;
    check(open("/sys/kernel/ostype", O_WRONLY) < 0 && errno == EROFS,
          "write sys file EROFS");
    errno = 0;
    check(open("/sys/kernel/ostype", O_RDWR) < 0 && errno == EROFS,
          "rdwr sys file EROFS");
    errno = 0;
    check(open("/sys", O_WRONLY) < 0 && errno == EISDIR,
          "write sys dir EISDIR");
    errno = 0;
    check(open("/sys/kernel/ostype", O_CREAT | O_EXCL, 0644) < 0
          && errno == EEXIST, "creat-excl existing sys file EEXIST");
    errno = 0;
    check(open("/sys/kernel/newfile", O_CREAT | O_WRONLY, 0644) < 0
          && errno == EROFS, "creat under sys EROFS");
    errno = 0;
    check(mkdir("/sys/foo", 0755) < 0 && errno == EROFS,
          "mkdir under sys EROFS");

    // ---- statfs, mounts, filesystems -----------------------------
    {
        struct statfs sf;
        check(statfs("/sys", &sf) == 0 && sf.f_type == SYSFS_MAGIC,
              "statfs sys magic 0x62656572");
    }
    check(has_mount("sysfs", "/sys", "sysfs", "ro"),
          "proc/mounts shows sysfs ro");
    check(has_fstype("sysfs"), "proc/filesystems has sysfs");
    check(syscall(SYS_fsopen, "sysfs", 0) >= 0, "fsopen sysfs ok");
    {
        int fd = syscall(SYS_fsopen, "sysfs", 0);
        if (fd >= 0) close(fd);
    }
    // mount sysfs on a scratch dir, then unmount (last: leaves no trace)
    check(mkdir("/t_sys", 0755) == 0, "mkdir /t_sys");
    int mounted = mount("sysfs", "/t_sys", "sysfs", 0, 0) == 0;
    check(mounted, "mount sysfs on /t_sys");
    if (mounted) {
        check(has_mount("sysfs", "/t_sys", "sysfs", "rw"),
              "proc/mounts shows sysfs on /t_sys rw");
        struct statfs sf;
        check(statfs("/t_sys", &sf) == 0 && sf.f_type == SYSFS_MAGIC,
              "statfs /t_sys sys magic");
        check(read_file("/t_sys/kernel/ostype", buf, sizeof(buf)) > 0
              && strcmp(buf, "Rustux\n") == 0,
              "mounted sysfs serves ostype");
        check(umount2("/t_sys", 0) == 0, "umount /t_sys");
    }
    errno = 0;
    check(mount("sysfs", "/sys", "sysfs", 0, 0) < 0 && errno == EBUSY,
          "remount over /sys EBUSY");

    if (fails) dprintf(2, "sysfstest: %d FAILURES\n", fails);
    else dprintf(2, "sysfstest: all pass\n");
    return fails;
}
