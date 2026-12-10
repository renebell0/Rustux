# writeback — fsync/fdatasync durability policy (rung 11, run-605)

Rust port of the writeback policy the kernel needs to make
`fsync(2)`/`fdatasync(2)` real over the ext2 write engine
(`kernel/src/ext2w.rs`, rung 02): dirty accounting, background /
throttle thresholds, expiry-driven periodic writeback, the
fsync-vs-fdatasync per-file distinction, and `sync_file_range(2)`
validation.

## Layout

- `writeback.h` / `writeback.c` — independent C reference
  (single-TU `#include` pattern, like ports/tmpfs: functions are
  `static`, the `.c` is never compiled standalone).
- `wrappers.c` — digest harness `wrap_wb_seq(seed, nops, seed2)`:
  a deterministic PRNG op sequence over the reference.
- `selftest.c` — hand-written boundary assertions (threshold
  edges 4/7 blocks, expiry edge 499/500 ticks, saturating
  extremes, fdatasync-keeps-metadata, sfr matrix).
- `rust/wrappers-rs/` — the Rust port (`src/port.rs`), copied
  verbatim into the kernel as `kernel/src/writeback.rs`.

## Rules (Linux, scaled to Rustux)

- Ticks are 100 Hz (`apic::TICKS`). Thresholds are in cache
  blocks (the engine cache holds 8): background at 4 dirty
  blocks, throttle at 7, expire after 500 ticks (5 s).
- `fsync` flushes data + all metadata; `fdatasync` flushes data
  + size only (size is needed to read the data back); a
  metadata-only change (utimens/chmod) needs `fsync` but not
  `fdatasync`, and survives a `fdatasync`.
- `sync_file_range`: offset/nbytes >= 0, flags subset of
  WRITE|WAIT_BEFORE|WAIT_AFTER (7); nbytes == 0 means "to EOF".
- All counters saturate; a corrupt/large input can never wrap a
  counter into "clean".

## Verify

```sh
./verify-all.sh   # C selftest + record + diff + gate
```

Last verified run 2026-12-10: C selftest PASS; record 219
cases, diff 219/219, gate PASSED (fmt/clippy/4 tests/size 2.4x).

## No linux-ref

No upstream tree is available in this environment (see the rung
tracking issue); the reference is written from the Linux
man pages / fs/sync.c rules and the engine's own contract, and
the kernel-side proof is the boot self-test plus the e2fsck
oracle in `tools/ext2w-hosttest/`.
