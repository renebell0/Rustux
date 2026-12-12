/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PROC_PARTITIONS_LOOP_NAME_H
#define PROC_PARTITIONS_LOOP_NAME_H

int loop_disk_name(int i, char *buf, unsigned long n);
int part_row(int major, int minor, unsigned long long sectors,
	     const char *name, char *buf, unsigned long n);

#endif
