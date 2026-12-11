# LTP harness v0 (rung 78)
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
# v0 scope: 20 cases, only syscall surface already implemented in
# Rustux. Deliberately OUT: network (DNS/slirp hang), ext2/3/4 write,
# io_uring, ptrace, namespaces, timing signals, fuzz/surgeon.
# Groups: identity/process 4, basic files 6, dirs 3, errno edges 4,
# memory/time 3. See ltp_cases.tsv for the case index.
#
# Oracle: host-Linux kernel as the live oracle (same binary runs
# natively and in Rustux). No full LTP clone (hundreds of MB,
# thousands of cases presupposing unwritten filesystems/network —
# noise, not signal); no Linux tree clone without coordinator say-so.
# ~/linux-ref does not exist; the formal tree-diff gate is N/A.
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

# Cases: 20 (ltp_cases.tsv, one row per check() in ltptest.c).
# Golden (host Linux, static-PIE): ltptest: 20/20 passed, rc=0.
# Rustux (QEMU): TBD at gate time — see HANDOVER run-602.

## Layout

- `kernel/user/ltptest.c` — the test binary (static-PIE, `check()`
  convention, exit = failures). Wired into `USER_ELFS`, the mkinitrd
  line, and the `lstest.S` root-record floor (104 -> 105: the initrd
  root gains the `ltptest` record; the kernel spawns every root ELF
  as a task at boot, so no runner list change is needed).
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
