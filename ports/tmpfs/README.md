# tmpfs/ramfs port (rung: tmpfs/ramfs)

Record → port → diff → gate with rust-anything, for the Rustux
tmpfs/ramfs mount implementation (`kernel/src/tmpfs.rs`).

## Method

1. **Record.** Host Linux behaviour was recorded live in a
   user+mount namespace (`unshare -rm`, MemTotal 8189844 KiB =
   2047461 pages) with `record-host.sh` and probes
   `/tmp/probe2.sh` … `/tmp/probe15.sh`. Full log:
   `host-record.txt`. No Linux source tree was available on this
   machine (`~/linux-ref` does not exist; the coordinator was not
   asked to clone it) — the record is behavioural, from the live
   kernel, not from reading upstream source.
2. **Reference.** `tmpfs_opts.h` + `tmpfs_opts.c`: a C option
   parser + accounting implementing exactly the recorded rules.
   Its functions are `static` (learned from lib-buddy: its core
   fns are `static inline`, which is what lets rust-anything
   `record` compile the unit file plus the included `.c` as
   separate translation units without multiple-definition link
   errors).
3. **Selftest.** `selftest.c`: table checks (~90 recorded cases),
   accounting checks, and LIVE mount checks (unshares itself,
   mounts tmpfs/ramfs, compares statfs/mode against the parser).
   Result 2026-12-10: **PASS (0 failures)**.
4. **Port.** `wrappers.c` (digest harness `wrap_tmpfs_seq`,
   PRNG-driven op sequence over 8 files, corpus = recorded
   option strings, TOTALRAM_PAGES fixed at 2047461) +
   `rust/wrappers-rs/` (created via `rust-anything bridge`
   — note: an empty `[workspace]` table was appended to its
   Cargo.toml because the repo-root Cargo.toml workspace
   otherwise blocks building the crate, and
   `rust-anything.json` root is the absolute port path).
   `src/port.rs`: full Rust port (core-only,
   `#![forbid(unsafe_code)]`, 6 unit tests).
5. **Gate.** `record`: **221 cases (0 dropped)**.
   `diff`: **221/221 exact match**. `gate`: **PASSED** (fmt,
   clippy no warnings, cargo test 6 tests / 34 assertions,
   unsafe 2 uses with SAFETY comments, lockfile, ported,
   size 2.6x, literals, runtime, spawns, tests, error cases,
   panics, build, recording unchanged, coverage, api,
   behavior 221/221). Held-out check skipped for C-ABI ports
   (gate says fuzz/held-out only applies to TS/JS napi and
   Python PyO3).
6. **Remount overlay (2026-12-10).** `parse_opts_from` parses
   over a base `TmpfsOpts` (keys given replace it, absent keys
   keep it) + a unit test, for the kernel's remount path — a
   flag-only remount must not reset a small tmpfs to the
   half-of-RAM defaults (the discarded-limits class of
   CVE-2026-99741). The 221 recorded cases exercise
   `parse_opts`, whose behaviour this refactor preserves by
   construction (same loop, different init), but the re-gate
   is PENDING: the build lock was never acquired (2 waits,
   900 s + 1200 s), so `verify-all.sh` has not re-run since
   the overlay landed. Re-run it before claiming the gate.

## Recorded rules (host Linux)

- tmpfs defaults: blocks = files = totalram_pages/2 (floor);
  fresh ffree = files−1 (mount root consumes 1 inode).
- `size=`: memparse, BASE-0 number (0x hex, leading 0 octal,
  else decimal) + one suffix k/K/m/M/g/G/t/T/p/P/e/E (1024^n,
  saturating); blocks = wrapping DIV_ROUND_UP(bytes, 4096), so
  size=2^64−1 wraps to 0 blocks. `%` = ceil(totalram_pages·
  pct/100) pages. size=0 legal. Leading/trailing space, `+`,
  `.`, double suffix, empty, `08`/`09`, `0x` with no digits →
  EINVAL. `0K` legal (0), `010M` = 8M, `0x10M` = 16M, `00M` = 0.
- `nr_blocks=`: base-0 u64; last of size/nr_blocks wins either
  way; valid iff ≤ LONG_MAX (2^63−1); u64max−1/u64max → EINVAL.
- `nr_inodes=`: base-0 u64; valid iff ≤ 2^54−1 (ULONG_MAX>>10);
  larger → EINVAL; 0 legal; `010` → 8, `0x10` → 16.
- `mode=`: octal digits only, applied as mode & 0o7777
  (`010000` → 0, `077777` → 0o7777); non-octal/empty/`0x…` →
  EINVAL. Default tmpfs root mode 0o1777, umask-independent.
- `uid=`/`gid=`: base-0 u32; duplicates last-wins. The host
  also requires the id to be mapped in the caller's user
  namespace; Rustux has no such mapping, so the port checks
  parse only — documented divergence.
- `mpol=`: accepted `bind:<list>`, `interleave:<list>`,
  `prefer:<list>`, `default`, `local`; list = comma-separated
  single decimal node ids. Rejected: `preferred*`, `bind`
  without list, empty, duplicate mpol=, `bind:0-1` (range
  rejected on this 1-node host — recorded as host-observed,
  NUMA-dependent). Stored opaquely (Rustux has no NUMA).
- Unknown key → EINVAL; bare key without `=` → EINVAL on
  tmpfs; empty segments skipped (trailing comma OK);
  duplicates of size/nr_blocks/nr_inodes/mode/uid/gid
  last-wins.
- ramfs: default root mode 0755 (not 01777); mode=/uid=/gid=
  parsed STRICTLY (bad values → EINVAL) and applied;
  size/nr_blocks/nr_inodes/mpol/unknown keys ignored entirely
  even with garbage values; statfs always blocks=0 files=0
  ffree=0; no limits (2 MiB write with size=1M succeeds).
- Enforcement: size limit counts ALLOCATED pages (sum
  ceil(len/4096) over live names); nr_inodes counts NAMES —
  every dentry incl. hardlink aliases, dirs, symlinks, fifos
  — plus the mount root.
- write: partial write up to remaining pages (write 6000 B
  into an 8192 B tmpfs holding a 6000 B file returned 2192),
  then ENOSPC on the NEXT write. fallocate past limit →
  ENOSPC (all-or-nothing).
- truncate growth past the limit SUCCEEDS on Linux (lazy
  pages). Rustux buffers are eager, so the kernel enforces
  the limit at truncate/grow time instead — documented
  divergence, safe direction.
- umount drops contents. remount with `size=` resizes;
  remount with bad/unknown option → EINVAL.

## Kernel copy rule

`kernel/src/tmpfs.rs` is a verbatim copy of the logic portion
of `rust/wrappers-rs/src/port.rs` (up to `statfs`, plus tests;
the digest harness stays port-crate-only). Change the port
first, re-run `rust-anything diff` + `gate` there, then copy
the logic here. The header of `kernel/src/tmpfs.rs` states
this. The kernel copy drops the crate-root-only
`#![forbid(unsafe_code)]` inner attribute (not valid in a
module file); the file contains no `unsafe` blocks.

## Re-verify

```sh
bash verify-all.sh
```

Runs the host selftest, builds `original.so`, and runs
`rust-anything record` + `diff` + `gate` in
`rust/wrappers-rs/`. Mirrors `ports/lib-buddy/verify-all.sh`.
