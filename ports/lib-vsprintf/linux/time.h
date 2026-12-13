/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/time.h> shim.
 * time64_t / struct timespec64 / struct tm are the upstream types
 * vsprintf.c (v7.4-rc3) uses for %pt; time64_to_tm() is provided by
 * timeconv.c (kernel/time/timeconv.c, v7.4-rc3, vendored). */
#pragma once
#include <linux/types.h>

typedef s64 time64_t;

struct timespec64 {
	time64_t tv_sec;
	long tv_nsec;
};

struct tm {
	int tm_sec;
	int tm_min;
	int tm_hour;
	int tm_mday;
	int tm_mon;
	int tm_year;
	int tm_wday;
	int tm_yday;
	int tm_isdst;
	long int tm_gmtoff;
	const char *tm_zone;
};

void time64_to_tm(time64_t totalsecs, int offset, struct tm *result);
