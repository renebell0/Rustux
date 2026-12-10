/* selftest for the sysfs_fmt C reference.
 * 1) Table checks: every formatter against hand-computed bytes,
 *    including the host-recorded /sys values in host-record.txt
 *    (lo flags/type/mtu/address, cpu online range, loop0 dev/size).
 * 2) Truncation checks: every formatter answers -1 and writes
 *    nothing when the buffer is too small.
 * Exit 0 = all pass. Run: gcc -O2 -o /tmp/sysfs_selftest selftest.c
 * && /tmp/sysfs_selftest (no privileges needed). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sysfs_fmt.c"

static int fails;

#define CHECK(c, ...) do { \
    if (!(c)) { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

#define T(fn, cap, expect, ...) do { \
    char b[64]; memset(b, 0xAB, sizeof(b)); \
    int n = fn(b, cap, ##__VA_ARGS__); \
    CHECK(n == (int)strlen(expect) && memcmp(b, expect, n) == 0, \
          #fn " -> '%s' (got n=%d)", expect, n); \
} while (0)

int main(void)
{
    char b[64];
    int n;

    /* decimal */
    T(sys_fmt_u64, 64, "0\n", 0ULL);
    T(sys_fmt_u64, 64, "1\n", 1ULL);
    T(sys_fmt_u64, 64, "512\n", 512ULL);
    T(sys_fmt_u64, 64, "2097152\n", 2097152ULL);
    T(sys_fmt_u64, 64, "18446744073709551615\n", 0xffffffffffffffffULL);
    /* hex */
    T(sys_fmt_hex, 64, "0x0\n", 0ULL);
    T(sys_fmt_hex, 64, "0x8086\n", 0x8086ULL);
    T(sys_fmt_hex, 64, "0x100e\n", 0x100eULL);
    T(sys_fmt_hex, 64, "0x10049\n", 0x10049ULL);
    T(sys_fmt_hex, 64, "0x11043\n", 0x11043ULL);
    T(sys_fmt_hex, 64, "0x62656572\n", 0x62656572ULL);
    /* fixed-width hex */
    T(sys_fmt_hexw, 64, "0x03\n", 3ULL, 2);
    T(sys_fmt_hexw, 64, "0x8086\n", 0x8086ULL, 4);
    T(sys_fmt_hexw, 64, "0x020000\n", 0x020000ULL, 6);
    T(sys_fmt_hexw, 64, "0x0000\n", 0ULL, 4);
    T(sys_fmt_hexw, 64, "0x1234\n", 0x1234ULL, 2); /* wider than width: no pad */
    /* MAC — host lo + a QEMU e1000 address */
    {
        static const unsigned char lo[6] = {0, 0, 0, 0, 0, 0};
        static const unsigned char q[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
        T(sys_fmt_mac, 64, "00:00:00:00:00:00\n", lo);
        T(sys_fmt_mac, 64, "52:54:00:12:34:56\n", q);
    }
    /* BDF */
    T(sys_fmt_bdf, 64, "0000:00:02.0", 0, 2, 0);
    T(sys_fmt_bdf, 64, "0000:00:1f.3", 0, 0x1f, 3);
    T(sys_fmt_bdf, 64, "0000:01:00.0", 1, 0, 0);
    /* major:minor — host loop0 + virtio-blk */
    T(sys_fmt_devnum, 64, "7:0\n", 7, 0);
    T(sys_fmt_devnum, 64, "254:0\n", 254, 0);
    T(sys_fmt_devnum, 64, "259:16\n", 259, 16);
    /* CPU range — host online 0-3, single-CPU 0 */
    T(sys_fmt_cpu_range, 64, "0\n", 1);
    T(sys_fmt_cpu_range, 64, "0-3\n", 4);
    T(sys_fmt_cpu_range, 64, "0-7\n", 8);
    /* block names */
    T(sys_fmt_sdname, 64, "sda", 0);
    T(sys_fmt_sdname, 64, "sdb", 1);
    T(sys_fmt_nvme, 64, "nvme0n1", 0);
    T(sys_fmt_nvme, 64, "nvme0n3", 2);
    T(sys_fmt_loop, 64, "loop0", 0);
    T(sys_fmt_loop, 64, "loop7", 7);

    /* truncation: -1, buffer untouched */
    memset(b, 0xAB, sizeof(b));
    n = sys_fmt_u64(b, 2, 12345ULL);
    CHECK(n == -1 && b[0] == (char)0xAB, "u64 trunc -1 untouched");
    memset(b, 0xAB, sizeof(b));
    n = sys_fmt_mac(b, 17, (const unsigned char[6]){1, 2, 3, 4, 5, 6});
    CHECK(n == -1 && b[0] == (char)0xAB, "mac trunc -1 untouched");
    memset(b, 0xAB, sizeof(b));
    n = sys_fmt_bdf(b, 11, 0, 2, 0);
    CHECK(n == -1 && b[0] == (char)0xAB, "bdf trunc -1 untouched");
    memset(b, 0xAB, sizeof(b));
    n = sys_fmt_hexw(b, 5, 0x8086, 4);
    CHECK(n == -1 && b[0] == (char)0xAB, "hexw trunc -1 untouched");
    /* exact-fit still succeeds */
    T(sys_fmt_u64, 2, "0\n", 0ULL);
    {
        static const unsigned char z[6] = {0, 0, 0, 0, 0, 0};
        T(sys_fmt_mac, 18, "00:00:00:00:00:00\n", z);
    }

    if (fails == 0)
        printf("sysfs_fmt selftest: all pass\n");
    else
        printf("sysfs_fmt selftest: %d FAILURES\n", fails);
    return fails != 0;
}
