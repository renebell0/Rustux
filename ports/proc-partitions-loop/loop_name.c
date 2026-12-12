// SPDX-License-Identifier: GPL-2.0-only
// C reference for the run-625 /proc/partitions loop-name fix.
//
// Upstream rules, quoted from ~/linux-ref (torvalds/linux, HEAD
// b3b75d4f1, shallow clone):
//   - drivers/block/loop.c:2012: sprintf(disk->disk_name, "loop%d", i);
//     the loop disk name is the literal prefix "loop" plus the decimal
//     index — no NUL, no padding, no other bytes.
//   - block/genhd.c show_partition: header
//     "major minor  #blocks  name\n\n" and one row per part:
//     seq_printf(seqf, "%4d  %7d %10llu %pg\n",
//                MAJOR(part->bd_dev), MINOR(part->bd_dev),
//                bdev_nr_sectors(part) >> 1, part);
//     #blocks is 512B sectors >> 1 (1KiB units); %pg is the disk/part
//     name, printed length-based by seq_file, not NUL-terminated.
//
// The Rustux bug: kernel/src/user.rs built the loop name with
//   nm[..5].copy_from_slice(b"loop");   // 4-byte source, 5-byte dest
//   nm[5] = b'0' + i as u8;             // digit one slot too far
//   proc_part_row(s, 7, i, i, 0, &nm[..6], ...);
// which panics on every read of /proc/partitions while any loop
// device is bound (blktest rebinds loop0). The fix is
//   nm[..4].copy_from_slice(b"loop");
//   nm[4] = b'0' + i as u8;
//   proc_part_row(s, 7, i, i, 0, &nm[..5], ...);
// A bare nm[..4] fix alone would still be wrong: SeqBuf::putmem is
// length-based, so &nm[..6] would emit "loop\0N" (NUL at index 4).
// This unit pins the fixed name bytes and the upstream row format
// against the C original via rust-anything record/diff/gate.
//
// The reference implementation below is a direct transcription of
// the two upstream lines above, in testable scalar form.
#include <stdio.h>

#include "loop_name.h"

// Upstream loop.c:2012, verbatim rule.
int loop_disk_name(int i, char *buf, unsigned long n)
{
	return snprintf(buf, n, "loop%d", i);
}

// Upstream genhd.c show_partition, verbatim format.
int part_row(int major, int minor, unsigned long long sectors,
	     const char *name, char *buf, unsigned long n)
{
	return snprintf(buf, n, "%4d  %7d %10llu %s\n", major, minor,
			sectors >> 1, name);
}
