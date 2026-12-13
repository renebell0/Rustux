/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <linux/rtc.h> shim. struct rtc_time layout
 * is the upstream one from include/linux/rtc.h. */
#pragma once
struct rtc_time {
	int tm_sec;
	int tm_min;
	int tm_hour;
	int tm_mday;
	int tm_mon;
	int tm_year;
	int tm_wday;
	int tm_yday;
	int tm_isdst;
};
