/* sysfs_fmt.c — pure attribute formatters for the Rustux /sys tree.
 * See sysfs_fmt.h for the contract. Every formatter computes the
 * full output length first and writes nothing when it does not fit:
 * the -1 path is as deterministic as the success path, which is
 * what makes the digest harness meaningful.
 */
#include "sysfs_fmt.h"

#include <string.h>

/* Write `n` bytes from `src` when they fit, else -1 without writing. */
static int emit(char *out, size_t cap, const char *src, size_t n)
{
    if (n > cap)
        return -1;
    memcpy(out, src, n);
    return (int)n;
}

/* Decimal digits of v into tmp (no NUL), returns the digit count. */
static unsigned dec_digits(uint64_t v, char tmp[20])
{
    unsigned n = 0;
    if (v == 0) {
        tmp[n++] = '0';
        return n;
    }
    char rev[20];
    unsigned r = 0;
    while (v > 0) {
        rev[r++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (r > 0)
        tmp[n++] = rev[--r];
    return n;
}

/* Lowercase hex digits of v into tmp (no NUL, no 0x), returns count. */
static unsigned hex_digits(uint64_t v, char tmp[16])
{
    static const char H[] = "0123456789abcdef";
    unsigned n = 0;
    if (v == 0) {
        tmp[n++] = '0';
        return n;
    }
    char rev[16];
    unsigned r = 0;
    while (v > 0) {
        rev[r++] = H[v & 0xf];
        v >>= 4;
    }
    while (r > 0)
        tmp[n++] = rev[--r];
    return n;
}

static int sys_fmt_u64(char *out, size_t cap, uint64_t v)
{
    char tmp[20];
    unsigned n = dec_digits(v, tmp);
    if (n + 1 > cap)
        return -1;
    memcpy(out, tmp, n);
    out[n] = '\n';
    return (int)(n + 1);
}

static int sys_fmt_hex(char *out, size_t cap, uint64_t v)
{
    char tmp[16];
    unsigned n = hex_digits(v, tmp);
    if (n + 3 > cap)
        return -1;
    out[0] = '0';
    out[1] = 'x';
    memcpy(out + 2, tmp, n);
    out[2 + n] = '\n';
    return (int)(n + 3);
}

static int sys_fmt_hexw(char *out, size_t cap, uint64_t v, unsigned w)
{
    char tmp[16];
    unsigned n = hex_digits(v, tmp);
    unsigned pad = n < w ? w - n : 0;
    if (pad + n + 3 > cap)
        return -1;
    out[0] = '0';
    out[1] = 'x';
    memset(out + 2, '0', pad);
    memcpy(out + 2 + pad, tmp, n);
    out[2 + pad + n] = '\n';
    return (int)(pad + n + 3);
}

static int sys_fmt_mac(char *out, size_t cap, const unsigned char mac[6])
{
    static const char H[] = "0123456789abcdef";
    if (18 > cap)
        return -1;
    for (int i = 0; i < 6; i++) {
        out[i * 3] = H[mac[i] >> 4];
        out[i * 3 + 1] = H[mac[i] & 0xf];
        if (i < 5)
            out[i * 3 + 2] = ':';
    }
    out[17] = '\n';
    return 18;
}

static int sys_fmt_bdf(char *out, size_t cap, unsigned bus, unsigned dev, unsigned fn)
{
    static const char H[] = "0123456789abcdef";
    if (12 > cap)
        return -1;
    memcpy(out, "0000:", 5);
    out[5] = H[(bus >> 4) & 0xf];
    out[6] = H[bus & 0xf];
    out[7] = ':';
    out[8] = H[(dev >> 4) & 0xf];
    out[9] = H[dev & 0xf];
    out[10] = '.';
    out[11] = (char)('0' + (fn & 0xf));
    return 12;
}

static int sys_fmt_devnum(char *out, size_t cap, unsigned major, unsigned minor)
{
    char a[20], b[20];
    unsigned na = dec_digits(major, a);
    unsigned nb = dec_digits(minor, b);
    if (na + 1 + nb + 1 > cap)
        return -1;
    memcpy(out, a, na);
    out[na] = ':';
    memcpy(out + na + 1, b, nb);
    out[na + 1 + nb] = '\n';
    return (int)(na + 1 + nb + 1);
}

static int sys_fmt_cpu_range(char *out, size_t cap, unsigned ncpu)
{
    if (ncpu <= 1)
        return emit(out, cap, "0\n", 2);
    char tmp[20];
    unsigned n = dec_digits(ncpu - 1, tmp);
    if (n + 3 > cap)
        return -1;
    out[0] = '0';
    out[1] = '-';
    memcpy(out + 2, tmp, n);
    out[2 + n] = '\n';
    return (int)(n + 3);
}

static int sys_fmt_sdname(char *out, size_t cap, unsigned idx)
{
    if (3 > cap)
        return -1;
    out[0] = 's';
    out[1] = 'd';
    out[2] = (char)('a' + (idx & 0x1f));
    return 3;
}

static int sys_fmt_nvme(char *out, size_t cap, unsigned idx)
{
    char tmp[20];
    unsigned n = dec_digits(idx + 1, tmp);
    if (6 + n > cap)
        return -1;
    memcpy(out, "nvme0n", 6);
    memcpy(out + 6, tmp, n);
    return (int)(6 + n);
}

static int sys_fmt_loop(char *out, size_t cap, unsigned idx)
{
    char tmp[20];
    unsigned n = dec_digits(idx, tmp);
    if (4 + n > cap)
        return -1;
    memcpy(out, "loop", 4);
    memcpy(out + 4, tmp, n);
    return (int)(4 + n);
}
