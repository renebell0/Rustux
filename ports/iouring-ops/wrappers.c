/* C reference for the Rustux io_uring sync-engine dispatch table.
 *
 * Mirrors kernel/src/user.rs: uring_run's per-op field validation and
 * the REGISTER_PROBE support bitmap (run-656, 63 ops in 0..=62).
 * This is the PURE part only: it answers what the dispatcher would do
 * without the fd layer — 0 means "fields OK, the op would proceed to
 * the fd layer"; -EINVAL/-EFAULT mean the arm rejects the SQE; the
 * timeout family resolves fully (-ETIME/-ENOENT/-ECANCELED) because
 * nothing ever parks in the synchronous engine.
 *
 * What this model deliberately does NOT cover (kernel-only):
 *  - user-VA validation of pointers (timespec/statxbuf/how/event) —
 *    the port takes timespec contents by value (ts_null/ts_sec/
 *    ts_nsec) instead of a pointer, so -EFAULT never arises here;
 *  - fd-layer outcomes (EBADF/ESPIPE/EEXIST/bytes moved/fd minted);
 *  - the CQ-overflow guard and the ring bookkeeping in enter().
 * Those are covered by kernel/user/urtest.c in QEMU.
 *
 * Errno values are the Linux numbers (EINVAL 22, ENOENT 2, ETIME 62,
 * ECANCELED 125). Field names follow struct io_uring_sqe
 * (/usr/include/linux/io_uring.h, kernel headers 6.8): off doubles as
 * addr2, addr doubles as splice_off_in, fidx@44 doubles as
 * splice_fd_in/file_index, a3 is addr3@48.
 */
#include <stdint.h>

#define UR_EINVAL (-22)
#define UR_ENOENT (-2)
#define UR_ETIME (-62)
#define UR_ECANCELED (-125)

/* Supported-op bitmap, index == opcode: 63 of 0..=62. Same table as
 * the kernel's REGISTER_PROBE arm (run-656). */
static const uint8_t UR_SUP[63] = {
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
	1, 1, 1, 1, 1, 1, 1,
};
#define UR_E2BIG (-7)
#define UR_EOPNOTSUPP (-95)

/* 1 if the sync engine implements op, 0 otherwise. */
int uring_op_supported(int op)
{
	if (op < 0 || op > 62)
		return 0;
	return UR_SUP[op];
}

/* Timespec validation shared by TIMEOUT and LINK_TIMEOUT (mirrors
 * uring_timeout_check): NULL timespec with count 0 is EINVAL, an
 * out-of-range sec/nsec is EINVAL; returns 0 when the op may run. */
static int uring_timeout_check(int ts_null, long long ts_sec,
			       long long ts_nsec, unsigned int count)
{
	if (ts_null)
		return count == 0 ? UR_EINVAL : 0;
	if (ts_sec < 0 || ts_nsec < 0 || ts_nsec >= 1000000000LL)
		return UR_EINVAL;
	return 0;
}

int uring_op_classify(int op, int fd, long long off, unsigned long long addr,
		      unsigned int len, unsigned int rwf, unsigned int ioprio,
		      unsigned int bufidx, unsigned int fidx,
		      unsigned long long a3, int ts_null, long long ts_sec,
		      long long ts_nsec, unsigned int posted)
{
	int e;
	switch (op) {
	case 0: /* NOP — nop_flags@28 subset (run-656) */
		if ((rwf & ~0x3fu) != 0)
			return UR_EINVAL;
		return 0;
	case 1: /* READV */
	case 2: /* WRITEV */
	case 3: /* FSYNC */
	case 6: /* POLL_ADD */
	case 9: /* SENDMSG */
	case 10: /* RECVMSG */
	case 22: /* READ */
	case 23: /* WRITE */
		return 0;
	case 46: /* URING_CMD — socket cmds (run-650) */
		if ((off >> 32) != 0 || (rwf & ~3u) != 0 || rwf == 3)
			return UR_EINVAL;
		if ((rwf & 2u) != 0)
			return UR_EOPNOTSUPP; /* multishot cmd: no CQE32 */
		if ((off & 0xffffffffLL) == 5 &&
		    (ioprio != 0 || len != 0 || rwf != 0))
			return UR_EINVAL; /* GETSOCKNAME prep */
		return 0;
	case 49: /* READ_MULTISHOT — buffer-select assumed (no sqflags
		   * in this model); addr/len/rwf/fidx/a3 must be zero */
		if (addr != 0 || len != 0 || rwf != 0 || fidx != 0 || a3 != 0)
			return UR_EINVAL;
		return 0;
	case 58: /* RECV_ZC — io_recvzc_prep fields (run-656); ifq
	 * existence and the TCP substrate are kernel-only */
		if (off != 0 || addr != 0 || a3 != 0 || rwf != 0)
			return UR_EINVAL;
		if ((ioprio & ~3u) != 0 || (ioprio & 2u) == 0)
			return UR_EINVAL;
		return 0;
	case 4: /* READ_FIXED */
	case 5: /* WRITE_FIXED */
		return 0;
	case 60: /* READV_FIXED */
	case 61: /* WRITEV_FIXED */
		if (len > 1024)
			return UR_EINVAL;
		return 0;
	case 20: /* FILES_UPDATE */
		if (rwf != 0 || fidx != 0 || len == 0)
			return UR_EINVAL;
		return 0;
	case 31: /* PROVIDE_BUFFERS */
		if (rwf != 0 || fidx != 0 || len == 0)
			return UR_EINVAL;
		if (fd <= 0 || fd > 32 || off < 0 || off > 65535)
			return UR_E2BIG;
		if (off + fd > 65536)
			return UR_EINVAL;
		return 0;
	case 32: /* REMOVE_BUFFERS */
		if (rwf != 0 || addr != 0 || len != 0 || off != 0 || fidx != 0)
			return UR_EINVAL;
		if (fd <= 0 || fd > 32)
			return UR_EINVAL;
		return 0;
	case 40: /* MSG_RING */
		if (bufidx != 0 || (rwf & ~3u) != 0 || addr > 1)
			return UR_EINVAL;
		if (addr == 0 && (a3 != 0 || (rwf & 1u) != 0 ||
				  ((rwf & 2u) == 0 && fidx != 0)))
			return UR_EINVAL;
		if (addr == 1 && len != 0)
			return UR_EINVAL;
		return 0;
	case 47: /* SEND_ZC */
		if ((ioprio & ~0x3du) != 0)
			return UR_EINVAL;
		return 0;
	case 48: /* SENDMSG_ZC */
		if ((ioprio & ~0x3du) != 0 || off != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 50: /* WAITID */
		if (addr != 0 || bufidx != 0 || a3 != 0 || rwf != 0)
			return UR_EINVAL;
		if ((fidx & ~0xe100000fu) != 0 || (fidx & 0xeu) == 0)
			return UR_EINVAL;
		if (len > 3 || ((len == 1 || len == 2) && fd <= 0))
			return UR_EINVAL;
		return 0;
	case 51: /* FUTEX_WAIT */
	case 52: /* FUTEX_WAKE */
		if (len != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		if ((fd & ~0x87) != 0 || (fd & 3) != 2 || off < 0)
			return UR_EINVAL;
		if (op == 51 && a3 == 0)
			return UR_EINVAL;
		return 0;
	case 53: /* FUTEX_WAITV */
		if (fd != 0 || bufidx != 0 || fidx != 0 || off != 0 ||
		    rwf != 0 || a3 != 0 || len == 0 || len > 8)
			return UR_EINVAL;
		return 0;
	case 54: /* FIXED_FD_INSTALL */
		if (off != 0 || addr != 0 || len != 0 || bufidx != 0 ||
		    fidx != 0 || a3 != 0 || (rwf & ~1u) != 0)
			return UR_EINVAL;
		return 0;
	case 59: /* EPOLL_WAIT */
		if (off != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		if (len == 0 || len > 16)
			return UR_EINVAL;
		return 0;
	case 7: /* POLL_REMOVE */
	case 14: /* ASYNC_CANCEL */
		return UR_ENOENT;
	case 8: /* SYNC_FILE_RANGE */
		if (addr != 0 || bufidx != 0 || fidx != 0 || (rwf & ~7u) != 0)
			return UR_EINVAL;
		return 0;
	case 11: /* TIMEOUT */
		e = uring_timeout_check(ts_null, ts_sec, ts_nsec, len);
		if (e != 0)
			return e;
		if (len > 0 && posted >= len)
			return 0;
		return UR_ETIME;
	case 12: /* TIMEOUT_REMOVE */
		if ((rwf & ~1u) != 0)
			return UR_EINVAL;
		return UR_ENOENT;
	case 13: /* ACCEPT */
		if (len != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 15: /* LINK_TIMEOUT */
		e = uring_timeout_check(ts_null, ts_sec, ts_nsec, len);
		if (e != 0)
			return e;
		return UR_ECANCELED;
	case 16: /* CONNECT */
		if (len != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 17: /* FALLOCATE */
		if (bufidx != 0 || rwf != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 18: /* OPENAT */
		if (bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 19: /* CLOSE */
		if (off != 0 || addr != 0 || len != 0 || rwf != 0 ||
		    bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 21: /* STATX */
		if (bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 24: /* FADVISE */
		if (off < 0 || bufidx != 0 || fidx != 0 || rwf > 5)
			return UR_EINVAL;
		return 0;
	case 25: /* MADVISE */
		if (bufidx != 0 || fidx != 0 || (addr & 4095ULL) != 0 || rwf > 23)
			return UR_EINVAL;
		return 0;
	case 26: /* SEND */
		if ((ioprio & ~5u) != 0 || ((ioprio & 4u) == 0 && bufidx != 0) ||
		    (int)len < 0 || (fidx >> 16) != 0)
			return UR_EINVAL;
		return 0;
	case 27: /* RECV */
		if ((ioprio & ~5u) != 0 || off != 0 ||
		    ((ioprio & 4u) == 0 && bufidx != 0) || fidx != 0 ||
		    (int)len < 0)
			return UR_EINVAL;
		return 0;
	case 28: /* OPENAT2 */
		if (bufidx != 0 || fidx != 0 || len < 24 || len > 4096)
			return UR_EINVAL;
		return 0;
	case 29: /* EPOLL_CTL */
		if (bufidx != 0 || fidx != 0 || len < 1 || len > 3)
			return UR_EINVAL;
		return 0;
	case 30: /* SPLICE */
		if (bufidx != 0 || off != -1 || addr != 0xFFFFFFFFFFFFFFFFULL ||
		    (rwf & ~0xfu) != 0)
			return UR_EINVAL;
		return 0;
	case 33: /* TEE */
		if (bufidx != 0 || off != 0 || addr != 0 || (rwf & ~0xfu) != 0)
			return UR_EINVAL;
		return 0;
	case 34: /* SHUTDOWN */
		if (off != 0 || addr != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 35: /* RENAMEAT */
		if (bufidx != 0 || fidx != 0 || (rwf & ~7u) != 0)
			return UR_EINVAL;
		return 0;
	case 36: /* UNLINKAT */
		if (bufidx != 0 || fidx != 0 || (rwf & ~0x200u) != 0)
			return UR_EINVAL;
		return 0;
	case 37: /* MKDIRAT */
		if (bufidx != 0 || fidx != 0 || off != 0)
			return UR_EINVAL;
		return 0;
	case 38: /* SYMLINKAT */
		if (bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 39: /* LINKAT */
		if (bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 41: /* FSETXATTR */
		if (bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 42: /* SETXATTR */
		if (bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 43: /* FGETXATTR */
		if (rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 44: /* GETXATTR */
		if (rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 45: /* SOCKET */
		if (addr != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 55: /* FTRUNCATE */
		if (addr != 0 || len != 0 || rwf != 0 || bufidx != 0 ||
		    fidx != 0 || off < 0)
			return UR_EINVAL;
		return 0;
	case 56: /* BIND */
		if (len != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 57: /* LISTEN */
		if (addr != 0 || off != 0 || rwf != 0 || bufidx != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	case 62: /* PIPE */
		if (fd != 0 || off != 0 || a3 != 0 || fidx != 0)
			return UR_EINVAL;
		return 0;
	default:
		return UR_EINVAL;
	}
}
