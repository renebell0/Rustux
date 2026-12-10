#!/bin/bash
# Sentinel check: the C reference (wrappers.c) must track the in-tree
# kernel dispatcher (kernel/src/user.rs). ~/linux-ref does not exist
# on this machine, so the kernel source itself is the reference —
# each sentinel below is a distinctive line of a uring_run arm or of
# the REGISTER_PROBE arm that this port transliterates. If the kernel
# moves, the port must move with it.
set -euo pipefail
cd "$(dirname "$0")"
K=../../kernel/src/user.rs
fail=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! grep -qF "$line" "$K" 2>/dev/null; then
    echo "DRIFT: sentinel missing in kernel/src/user.rs: $line"
    fail=1
  fi
done <<'SENTINELS'
11 => {
TIMEOUT — the synchronous engine has no async wait
12 => {
TIMEOUT_REMOVE — nothing ever parks
15 => {
LINK_TIMEOUT — the linked op already completed
21 => {
STATX — fd=dirfd, addr=path, off/addr2=statxbuf,
24 => {
FADVISE — negative offsets are EINVAL upstream;
25 => {
MADVISE — addr/len/advice straight through
28 => {
OPENAT2 — fd=dirfd, addr=path, off=how*, len=how size;
29 => {
EPOLL_CTL — fd=epfd, off=target fd, len=op, addr=event.
30 => {
SPLICE — fd=fd_out, off=off_out, addr=splice_off_in,
33 => {
TEE — fd=fd_out, splice_fd_in@44=fd_in, len, flags.
35 => {
RENAMEAT — fd=old_dfd, addr=oldpath, off=newpath,
36 => {
UNLINKAT — fd=dirfd, addr=path, rw_flags=unlink flags
37 => {
MKDIRAT — fd=dirfd, addr=path, len=mode.
38 => {
SYMLINKAT — fd=new_dfd, addr=target, off=linkpath.
39 => {
LINKAT — fd=old_dfd, addr=oldpath, off=newpath,
55 => {
FTRUNCATE — fd, off=new length
last_op=62 (PIPE)
Supported-op bitmap, index == opcode: 44 of 0..=62.
crate::syscall::sys_statx((fd as u32) as u64, addr, rwf as u64, len as u64, off as u64)
crate::syscall::sys_openat2((fd as u32) as u64, addr, off as u64, len as u64)
fd_epoll_ctl(fd as u64, len as u64, off as u64, addr)
sys_splice(fidx as u64, 0, fd as u64, 0, len as u64, rwf as u64)
sys_tee(fidx as u64, fd as u64, len as u64, rwf as u64)
crate::syscall::sys_renameat2((fd as u32) as u64, addr, len as u64, off as u64, rwf as u64)
crate::syscall::sys_unlinkat((fd as u32) as u64, addr, rwf as u64)
crate::syscall::sys_mkdirat((fd as u32) as u64, addr, len as u64)
crate::syscall::sys_symlinkat(addr, (fd as u32) as u64, off as u64)
crate::syscall::sys_linkat((fd as u32) as u64, addr, len as u64, off as u64, rwf as u64)
fd_ftruncate(fd as u64, off as u64)
sys_fadvise64(fd as u64, off as u64, len as u64, rwf as u64)
sys_madvise(addr, len as u64, rwf as u64)
SENTINELS
if [ "$fail" = 0 ]; then
  echo "iouring-ops sentinels all present in kernel/src/user.rs"
else
  echo "check-sources FAILED: kernel dispatcher drifted — re-extract"
  exit 1
fi
