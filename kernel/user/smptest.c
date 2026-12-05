/* Rustux userspace: /proc/cpuinfo SMP enumeration proof.
 * Reads the whole file, counts "processor\t:" lines, requires >= 2
 * (the gate boots -smp 4), and sanity-checks each block carries a
 * vendor_id. Exit code = failures. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    char buf[16384];
    int fd = open("/proc/cpuinfo", O_RDONLY);
    check(fd >= 0, "open /proc/cpuinfo");
    if (fd < 0) return 1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    check(n > 0, "read /proc/cpuinfo");
    if (n <= 0) return 1;
    buf[n] = 0;

    int procs = 0, vendors = 0;
    for (char *p = buf; (p = strstr(p, "processor\t:")) != NULL; p++) {
        procs++;
        /* vendor_id must appear later in the same block */
        char *vend = strstr(p, "vendor_id\t:");
        char *next = strstr(p + 1, "processor\t:");
        if (vend && (!next || vend < next)) vendors++;
    }
    printf("cpuinfo: %d processors, %d vendor blocks\n", procs, vendors);
    check(procs >= 2, "smp: at least 2 processors enumerated");
    check(vendors == procs, "smp: every processor block has vendor_id");

    if (failures == 0) printf("smptest: all checks passed\n");
    return failures;
}
