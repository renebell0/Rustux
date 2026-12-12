// SPDX-License-Identifier: GPL-2.0-only
// C selftest for the run-625 reference: the upstream name rule and
// row format, without any harness. Exits non-zero on mismatch.
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "loop_name.h"

int main(void)
{
	char buf[64];

	assert(loop_disk_name(0, buf, sizeof(buf)) == 5);
	assert(strcmp(buf, "loop0") == 0);
	assert(loop_disk_name(7, buf, sizeof(buf)) == 5);
	assert(strcmp(buf, "loop7") == 0);
	assert(part_row(7, 0, 2048, "loop0", buf, sizeof(buf)) > 0);
	assert(strcmp(buf, "   7        0       1024 loop0\n") == 0);
	assert(part_row(7, 7, 1099511627776ULL, "loop7", buf, sizeof(buf)) > 0);
	assert(strcmp(buf, "   7        7 549755813888 loop7\n") == 0);
	printf("selftest: ok\n");
	return 0;
}
