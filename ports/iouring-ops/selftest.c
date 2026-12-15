/* Behavior-verifying selftest for the iouring-ops dispatch table. */
#include <stdio.h>
#include <stdint.h>
#include "wrappers.c"

static int fails = 0;
#define check(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

/* classify(op, fd, off, addr, len, rwf, ioprio, bufidx, fidx, a3,
 *           ts_null, ts_sec, ts_nsec, posted) */
#define C(op, fd, off, addr, len, rwf, ioprio, bufidx, fidx, a3, \
          ts_null, ts_sec, ts_nsec, posted) \
    uring_op_classify(op, fd, off, addr, len, rwf, ioprio, bufidx, fidx, a3, \
                      ts_null, ts_sec, ts_nsec, posted)

int main(void)
{
	int sup = 0;
	for (int op = 0; op <= 62; op++)
		sup += uring_op_supported(op);
	check(sup == 63, "support bitmap: 63 ops");
	check(uring_op_supported(62) == 1, "PIPE supported");
	check(uring_op_supported(63) == 0, "63 unsupported");
	check(uring_op_supported(-1) == 0, "-1 unsupported");
	check(uring_op_supported(4) == 1, "READ_FIXED supported");
	check(uring_op_supported(51) == 1, "FUTEX_WAIT supported");
	check(uring_op_supported(46) == 1, "URING_CMD supported");
	check(uring_op_supported(49) == 1, "READ_MULTISHOT supported");
	check(uring_op_supported(58) == 1, "RECV_ZC supported");
	check(C(31, 2, 10, 0x1000, 32, 0, 0, 7, 0, 0, 1, 0, 0, 0) == 0, "PROVIDE valid");
	check(C(31, 99, 10, 0x1000, 32, 0, 0, 7, 0, 0, 1, 0, 0, 0) == -7, "PROVIDE nbufs E2BIG");
	check(C(40, 4, 0xd01, 0, 123, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0, "MSG_DATA valid");
	check(C(40, 4, 0, 2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "MSG bad cmd");
	check(C(47, 3, 0, 0x1000, 16, 0, 4, 0, 0, 0, 1, 0, 0, 0) == 0, "SEND_ZC fixed valid");
	check(C(50, 99, 0x2000, 0, 1, 0, 0, 0, 4, 0, 1, 0, 0, 0) == 0, "WAITID valid");
	check(C(50, 99, 0x2000, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "WAITID no class");
	check(C(51, 2, 42, 0x1000, 0, 0, 0, 0, 0, 0xffffffffULL, 1, 0, 0, 0) == 0, "FUTEX_WAIT valid");
	check(C(51, 2, 42, 0x1000, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "FUTEX_WAIT mask 0");
	check(C(53, 0, 0, 0x1000, 9, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "WAITV nr 9 cap");
	check(C(59, 3, 0, 0x1000, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0, "EPOLL_WAIT valid");
	check(C(46, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0, "URING_CMD SIOCINQ valid");
	check(C(46, 3, 0, 0, 0, 4, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "URING_CMD bad flags");
	check(C(46, 3, 4, 0, 0, 2, 0, 7, 0, 0, 1, 0, 0, 0) == -95, "URING_CMD multishot EOPNOTSUPP");
	check(C(49, 3, 0, 0, 0, 0, 0, 7, 0, 0, 1, 0, 0, 0) == 0, "READ_MULTISHOT valid");
	check(C(49, 3, 0, 0x1000, 0, 0, 0, 7, 0, 0, 1, 0, 0, 0) == -22, "READ_MULTISHOT addr EINVAL");
	check(C(58, 3, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0) == 0, "RECV_ZC valid");
	check(C(58, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "RECV_ZC no multishot");
	check(C(58, 3, 0, 0x1000, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0) == -22, "RECV_ZC addr");
	check(C(0, -1, 0, 0, 0, 0x40, 0, 0, 0, 0, 1, 0, 0, 0) == -22, "NOP bad flags");
	check(C(0, -1, 1, 2, 0, 0x21, 0, 0, 0, 0, 1, 0, 0, 0) == 0, "NOP_CQE32 fields");

	/* timeout family */
	check(C(11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == -62,
	      "TIMEOUT bare -> -ETIME");
	check(C(11, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1) == 0,
	      "TIMEOUT count reached -> 0");
	check(C(11, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -62,
	      "TIMEOUT count unreached -> -ETIME");
	check(C(11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "TIMEOUT null+count0 -> -EINVAL");
	check(C(11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1000000000, 0) == -22,
	      "TIMEOUT nsec range -> -EINVAL");
	check(C(12, 0, 0, 0x1234, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -2,
	      "TIMEOUT_REMOVE -> -ENOENT");
	check(C(12, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "TIMEOUT_REMOVE bad flag -> -EINVAL");
	check(C(15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0) == -125,
	      "LINK_TIMEOUT -> -ECANCELED");

	/* path / fd ops: valid + one-field-bad */
	check(C(21, 3, 0x2000, 0x1000, 0xfff, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "STATX valid -> 0");
	check(C(21, 3, 0x2000, 0x1000, 0xfff, 0, 0, 1, 0, 0, 1, 0, 0, 0) == -22,
	      "STATX bufidx -> -EINVAL");
	check(C(24, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "FADVISE valid -> 0");
	check(C(24, 3, 0, 0, 0, 6, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "FADVISE advice 6 -> -EINVAL");
	check(C(24, 3, -1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "FADVISE neg off -> -EINVAL");
	check(C(25, 0, 0, 0x1000, 4096, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "MADVISE valid -> 0");
	check(C(25, 0, 0, 0x1001, 4096, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "MADVISE unaligned -> -EINVAL");
	check(C(25, 0, 0, 0x1000, 4096, 24, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "MADVISE advice 24 -> -EINVAL");
	check(C(28, 3, 0x3000, 0x1000, 24, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "OPENAT2 valid -> 0");
	check(C(28, 3, 0x3000, 0x1000, 16, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "OPENAT2 len 16 -> -EINVAL");
	check(C(29, 3, 5, 0x1000, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "EPOLL_CTL valid -> 0");
	check(C(29, 3, 5, 0x1000, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "EPOLL_CTL op 0 -> -EINVAL");
	check(C(30, 5, -1, 0xFFFFFFFFFFFFFFFFULL, 16, 0, 0, 0, 3, 0, 1, 0, 0, 0) == 0,
	      "SPLICE valid -> 0");
	check(C(30, 5, 0, 0xFFFFFFFFFFFFFFFFULL, 16, 0, 0, 0, 3, 0, 1, 0, 0, 0) == -22,
	      "SPLICE off 0 -> -EINVAL");
	check(C(30, 5, -1, 0xFFFFFFFFFFFFFFFFULL, 16, 0x10, 0, 0, 3, 0, 1, 0, 0, 0) == -22,
	      "SPLICE flags 0x10 -> -EINVAL");
	check(C(33, 5, 0, 0, 16, 0, 0, 0, 3, 0, 1, 0, 0, 0) == 0,
	      "TEE valid -> 0");
	check(C(35, 3, 0x2000, 0x1000, 0xFFFFFF9C, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "RENAMEAT valid -> 0");
	check(C(35, 3, 0x2000, 0x1000, 0xFFFFFF9C, 8, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "RENAMEAT flags 8 -> -EINVAL");
	check(C(36, 3, 0, 0x1000, 0, 0x200, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "UNLINKAT REMOVEDIR -> 0");
	check(C(36, 3, 0, 0x1000, 0, 0x400, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "UNLINKAT flags 0x400 -> -EINVAL");
	check(C(55, 3, 10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "FTRUNCATE valid -> 0");
	check(C(55, 3, -1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "FTRUNCATE neg len -> -EINVAL");
	check(C(62, 0, 0, 0x1000, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == 0,
	      "PIPE valid -> 0");
	check(C(62, 1, 0, 0x1000, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "PIPE fd!=0 -> -EINVAL");
	check(C(99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "unknown op -> -EINVAL");
	check(C(7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0) == -2,
	      "POLL_REMOVE -> -ENOENT");
	check(C(8, 3, 0, 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 0) == -22,
	      "SYNC_FILE_RANGE bad flags -> -EINVAL");

	printf("selftest: %d failures\n", fails);
	return fails;
}
