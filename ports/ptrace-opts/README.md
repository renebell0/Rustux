# ptrace-opts (run-568) — record / diff

The PTRACE_O_* options rung. There is no `~/linux-ref` on this VM, so
the record leg is **the host kernel itself**: the semantics below were
verified on real Linux (host kernel 7.0.0-56-generic, 2026-12-10) with
small probe programs, and are encoded in `kernel/user/ptrtest2.c`
(host-runnable AND Rustux-runnable, static-PIE, `check()` convention).

## Host-verified semantics (the record)

- Syscall stop: WITHOUT TRACESYSGOOD -> stop sig 5, GETSIGINFO
  signo=5 code=5. WITH TRACESYSGOOD -> stop sig 0x85, signo=5
  code=133 (0x85). `si_signo` is always 5 (SIGTRAP); `si_code`
  carries the stop value.
- Events: wait status `(event<<16)|(5<<8)|0x7f`, GETSIGINFO signo=5,
  si_code=`(event<<8)|5`. FORK=1, VFORK=2, CLONE=3, EXEC=4,
  VFORK_DONE=5, EXIT=6, SECCOMP=7, STOP=128. GETEVENTMSG returns the
  new child's pid (fork/vfork/clone/done), own pid (exec), wait
  status (exit: `exit(n)` -> `n<<8`, signal death -> signo),
  RET_DATA low 16 bits (seccomp).
- Child-creation event kind comes from the clone FLAGS, not the
  syscall (Linux `fork_traceflag`): CLONE_VFORK -> VFORK, exit signal
  != SIGCHLD -> CLONE, else FORK. Plain `clone(SIGCHLD)` reports FORK.
- VFORK_DONE fires at child exec/exit when TRACEVFORKDONE is armed
  (sequence: VFORK event -> child SIGSTOP -> VFORK_DONE -> parent
  returns from vfork).
- Plain exec-stop (no TRACEEXEC): sig 5, event 0, si_code 0.
- EXIT event: a signal death is preceded by the delivery-stop
  (CONT(sig) -> EXIT event -> CONT -> dies by that signal).
- SETOPTIONS with unknown bits -> -1 EINVAL (mask `0x3000ff`).
  GETEVENTMSG with no event -> 0.
- SEIZE(options) applies the options with no initial stop.
  PTRACE_INTERRUPT works ONLY on SEIZE'd tracees (ATTACH'd -> EIO);
  it reports stop sig 5, event 128.
- Seccomp RET_TRACE + TRACESECCOMP: event 7 stop, msg = RET_DATA
  low 16 bits; after CONT the syscall proceeds.
- EXITKILL: tracer exit kills the tracee (SIGKILL).
- `si_addr` on event stops is a small value that is NOT the tracee
  RIP (and 0 for the initial SIGSTOP); its meaning was not
  determined, so no test asserts it.
- A traced parent whose (grand)child died stops with a SIGCHLD
  delivery-stop when resumed (the death notification goes to the
  real parent even though the tracer reaps the status). The test
  sails past it (`wait_exit`).
- The tracer's waitpid on an auto-traced grandchild reports the
  exit status, but the real parent reaps the zombie (host). Rustux
  reparents the child to the tracer and the tracer reaps it — the
  signal-0 clone check accepts either outcome.
- A SEIZE'd parent's auto-traced children stop with a group-stop
  (SIGTRAP + event 128), not SIGSTOP (host). Rustux always uses
  SIGSTOP for the auto-trace stop — documented divergence, the test
  accepts both.
- This host runs Yama ptrace_scope=1: a tracer may attach only to
  its descendants (a sibling attach EPERMs). The EXITKILL section
  structures around it (the tracer forks its own victim).

## Files

- `record/host_ptrtest2.out` — ptrtest2 on the host: **0 failures**
  (the expected output; the Rustux `make run` log must match it).
- `record/host_ptrtest.out` — ptrtest on the host: 16 failures.
  These are PRE-EXISTING host/Rustux divergences (identical on the
  baseline `ptrtest.c` before this rung: FIX_EFLAGS mask, POKEUSER
  kernel-RIP validation, PEEKUSER orig_rax window, PEEK/POKE data,
  CONT/DETACH sig=32, singlestep, KILL, orig_rax getpid caching,
  suspend-stop EINTR). They are Rustux-specific semantics, not
  regressions — on Rustux ptrtest is green (suite gate).
- `record/int_probe.c` — the surviving probe (INTERRUPT/SEIZE rule).
  The other probe sources (`ptrace_probe.c`, `clone_probe.c`,
  `clone_flags.c`, `thread_probe.c`, `exit_probe.c`, `ek_probe.c`,
  `sig0_probe.c`, `siaddr.c`, `addrcheck.c`, `fork_dbg.c`,
  `seize_dbg.c`) were lost when /tmp was wiped mid-rung; the
  semantics they established are recorded above and encoded in
  `kernel/user/ptrtest2.c`.

## Use

- `./run-record.sh` — rebuild ptrtest2/ptrtest from `kernel/user`
  with the Makefile rule (`gcc -static-pie -O2`), install the
  dummies at `/ptrtest2` + `/ptrtest` (needs root — the execl
  targets are absolute), run both on the host, refresh
  `record/host_*.out`.
- `./diff.sh <rustux-make-run-log>` — extracts the ptrtest2/ptrtest
  lines from a Rustux `make run` log and checks both report
  0 failures (ptrtest2 must match the host record exactly; ptrtest
  must be 0 on Rustux even though the host record shows 16 — see
  above). Exits non-zero on any mismatch. The guest serial log is
  CRLF, so the comparison strips trailing `\r`; the FAIL-lines
  check allowlists the two known baltest CPU-migration base
  residuals (`busy tasks spread across >=3 cpus`, `at least 2
  children ran on >=2 cpus`), which appear on the unmodified base.

## run-628 (fix rung, 2026-12-11)

Gate2 wedged twice — ptrtest (tracer `Blocked Child(tracee)`,
tracee Stopped) and sctest (parent `Blocked` on an Exited child,
pend 0x0). Fixes, both in `kernel/src/user.rs`: `ptrace_gate_exit`
clears the syscall-stop phase without stopping when a `PT_CONT`
resume disarmed tracing (`sys_ph == 1 && ptr_sys == 0`); `task_exit_inner`
lost its `done` early-park, so every fresh fatal death runs
`exit_bookkeeping` (wake + SIGCHLD + fd release). Gate4b: boot
PASS (qemu exit 33), 157 tasks, frames 172266 -> 172266 zero leak,
ptrtest/ptrtest2/sctest 0 failures; `diff.sh` exits 0 on the gate4b
log. See `HANDOVER.md` (run-628 section) for the full account.
