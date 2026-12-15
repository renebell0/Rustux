# ports/iouring-ops — io_uring dispatch table (run-596, extended run-644, run-650, run-656)

Pure-model port of the Rustux io_uring sync-engine dispatcher
(`kernel/src/user.rs`: `uring_run` + the `REGISTER_PROBE` support
bitmap). The kernel implements 63 opcodes in 0..=62 (run-650 added buffer
rings, READ_MULTISHOT and socket URING_CMD; run-656 added
CQE32/CQE_MIXED + NODEV zcrx RECV_ZC and NOP flag validation); this port pins
the dispatch contract: which ops exist, which SQE field combinations
each arm rejects with `-EINVAL`, and the pure timeout outcomes
(`-ETIME` / `-ENOENT` / `-ECANCELED`).

## What is ported

- `uring_op_supported(op) -> int`: 1 if the engine implements `op`.
- `uring_op_classify(op, fd, off, addr, len, rwf, ioprio, bufidx,
  fidx, a3, ts_null, ts_sec, ts_nsec, posted) -> int`: the CQE result
  the dispatcher would post without the fd layer — `0` means "fields
  OK, proceed", `-EINVAL` invalid fields, `-ENOENT`/`-ECANCELED`/
  `-ETIME` the pure timeout outcomes, `-EINVAL` for unsupported ops
  (the kernel default arm).

## What is NOT in the port (kernel-only, covered by urtest.c)

- User-VA validation of pointers (timespec/statxbuf/how/event) — the
  port takes timespec contents by value, so `-EFAULT` never arises.
- Fd-layer outcomes: `EBADF`/`ESPIPE`/`EEXIST`, bytes moved, fds
  minted, `ENOMEM` on uncommitted madvise ranges.
- Ring bookkeeping: CQ-overflow guard, SQ/CQ head/tail movement.

## Layout

- `wrappers.c` — C reference (the "original").
- `rust/wrappers-rs/` — Rust port (`src/port.rs`, `src/lib.rs`),
  `rust-anything.json`, `inputs.jsonl` (deterministic cases from
  `gen_cases.py`), `cases.jsonl` (recorded from the original).
- `selftest.c` — host selftest of the C reference (63-op bitmap,
  timeout matrix, one-field-bad vectors).
- `check-sources.sh` — sentinel check against `kernel/src/user.rs`
  (the in-tree reference; `~/linux-ref` does not exist here).
- `verify-all.sh` — full pipeline: sentinels, selftest, record,
  build, diff, gate.
- `gen_cases.py` — deterministic input generator (all opcodes
  -5..70 for `supported`; per-op zero/valid/one-field-bad vectors,
  timeout matrix, seeded random vectors for `classify`).

## Run

```sh
./verify-all.sh
```
