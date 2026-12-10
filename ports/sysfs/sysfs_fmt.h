/* sysfs_fmt.h — pure attribute formatters for the Rustux /sys tree.
 *
 * Every leaf under /sys is one short value: a decimal, a 0x-prefixed
 * hex, a MAC, a PCI BDF name, a block name, a major:minor pair, or a
 * CPU range. These formatters are the single source of truth for
 * those bytes: the C reference here, the Rust port in
 * rust/wrappers-rs/src/port.rs, and the textual copy the kernel
 * carries in kernel/src/sysfmt.rs all render the same input to the
 * same bytes. The digest harness (wrappers.c) drives them with a
 * PRNG sequence; `rust-anything diff` compares digests.
 *
 * Contract: each fn writes exactly the bytes shown (a trailing '\n'
 * where the attribute is a value line, none where it is a name) into
 * out[..cap] and returns the byte count, or -1 when cap is too
 * small — nothing is written in that case, so the -1 is digest-safe.
 */
#ifndef SYSFS_FMT_H
#define SYSFS_FMT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* "%llu\n" */
static int sys_fmt_u64(char *out, size_t cap, uint64_t v);
/* "0x%llx\n" */
static int sys_fmt_hex(char *out, size_t cap, uint64_t v);
/* "0x%0*llx\n" — width 2/4/6 for revision/vendor/class. */
static int sys_fmt_hexw(char *out, size_t cap, uint64_t v, unsigned w);
/* "%02x:%02x:%02x:%02x:%02x:%02x\n" */
static int sys_fmt_mac(char *out, size_t cap, const unsigned char mac[6]);
/* "0000:%02x:%02x.%u" — PCI domain:bus:device.function, no newline. */
static int sys_fmt_bdf(char *out, size_t cap, unsigned bus, unsigned dev, unsigned fn);
/* "%u:%u\n" */
static int sys_fmt_devnum(char *out, size_t cap, unsigned major, unsigned minor);
/* "0\n" for one CPU, "0-%u\n" otherwise. */
static int sys_fmt_cpu_range(char *out, size_t cap, unsigned ncpu);
/* "sd%c" — idx 0 -> sda. No newline (a directory name). */
static int sys_fmt_sdname(char *out, size_t cap, unsigned idx);
/* "nvme0n%u" — idx is 0-based, the name is 1-based. No newline. */
static int sys_fmt_nvme(char *out, size_t cap, unsigned idx);
/* "loop%u" — no newline. */
static int sys_fmt_loop(char *out, size_t cap, unsigned idx);

#ifdef __cplusplus
}
#endif

#endif /* SYSFS_FMT_H */
