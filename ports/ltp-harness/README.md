# LTP harness (rung 78 v0; run-649 expansion)
#
# Diff-test: the same static-PIE `ltptest` binary runs natively on host
# Linux (golden) and under QEMU Rustux; the two outputs must be identical.
# The binary's output is deterministic by design (FAIL lines carry only
# the case id; the summary carries only the pass count), so the diff
# needs no normalization of pids, addresses, or timestamps — there are
# none in the output. `run-diff.sh` still greps the summary line and
# the FAIL lines explicitly, so a stray volatile field fails loudly
# instead of being silently normalized away.
#
# Scope: 54 cases (v0 was 20; run-649 added 34), only syscall
# surface already implemented in Rustux, in the shape of the
# corresponding upstream LTP cases (waitpid01, open06, pread01,
# link01, symlink01, fcntl01, pipe01, poll01, epoll_ctl01,
# eventfd01, socketpair01, uname01, clock_gettime01, madvise01,
# ...). Deliberately OUT: network (DNS/slirp hang), ext2/3/4
# write, io_uring, ptrace, namespaces, timing signals,
# fuzz/surgeon. Groups: identity/process 4+5, basic files 6+10,
# dirs 3+2, errno edges 4+2, memory/time 3+2, fds/pipes/
# readiness 7, system/limits 6. See ltp_cases.tsv for the index.
# Semantics of every added syscall were checked against the
# Linux v7.4-rc3 tree in ~/linux-ref before writing the case
# (fs/read_write.c pread/pwrite pos handling, fs/namei.c
# rename/link/symlink, fs/open.c chmod/ftruncate/chdir,
# fs/fcntl.c, fs/pipe.c, fs/eventfd.c, fs/eventpoll.c,
# fs/select.c poll, net/socket.c socketpair, kernel/sys.c
# gettid/getpgid/uname/getrlimit/prctl/umask/sysinfo,
# kernel/signal.c kill, kernel/sched/syscalls.c sched_yield,
# kernel/exit.c wait4, kernel/time/posix-timers.c
# clock_gettime, mm/madvise.c).
#
# Oracle: host-Linux kernel as the live oracle (same binary runs
# natively and in Rustux). No full LTP clone (hundreds of MB,
# thousands of cases presupposing unwritten filesystems/network —
# noise, not signal). ~/linux-ref (v7.4-rc3) is the semantics
# reference for case selection, not a diff target.
#
# Usage:
#   ./run-diff.sh            # host golden -> expected.txt, then
#                            # QEMU Rustux run -> actual.txt, diff.
#                            # Needs the build lock for the QEMU leg;
#                            # run from the repo root.
#   ./verify-all.sh          # gcc -fsyntax-only + host selftest of
#                            # the runner + case-count cross-check.
#
# The rust-anything gate is N/A by design for this rung: the harness
# is orchestration, not a C->Rust port; diff 100% comes from
# run-diff.sh (same precedent as rungs 96/97 with their equivalent
# gates). There is no Rust port to record/diff/gate here.

# Cases: 54 (ltp_cases.tsv, one row per check() in ltptest.c).
# Golden (host Linux, static-PIE): ltptest: 54/54 passed, rc=0.
# Rustux (QEMU): see HANDOVER run-649 for the gate result.
# The case count is derived from ltp_cases.tsv by both scripts;
# it is not hardcoded anywhere.

## Layout

- `kernel/user/ltptest.c` — the test binary (static-PIE, `check()`
  convention, exit = failures). Already wired into `USER_ELFS`
  and the mkinitrd line since v0; run-649 adds no root ELF, so
  the `lstest.S` floor (110) is untouched. New cases assume no
  fd number (MAX_FDS=16) and clean up every scratch name.
- `ltp_cases.tsv` — case index (id, syscall, args, expected, tags).
- `run-diff.sh` — golden vs Rustux diff driver.
- `verify-all.sh` — syntax + host selftest + case-count cross-check.

## Adding a case

1. Add one `check(ok, "<new-id>")` to `ltptest.c` (one check per
   case; compound sub-assertions with `&&` inside the case).
2. Add one row to `ltp_cases.tsv` with the same id.
3. Re-run the host golden (`./run-diff.sh` step 1 or
   `gcc -static-pie -O2 -o /tmp/ltptest kernel/user/ltptest.c`).
4. Only syscalls already implemented in Rustux; no network, no
   timing-dependent assertions, no output with volatile fields.
