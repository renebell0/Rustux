# ports/sysfs — /sys attribute formatters

The /sys tree (rung 85, run-567) renders every leaf through one of
ten pure formatters in `sysfs_fmt.c` — decimal, hex, fixed-width hex,
MAC, PCI BDF name, major:minor, CPU range, sd/nvme/loop names. This
port gates those formatters with rust-anything, following the
rung-82 tmpfs pattern (a C reference verified against the host, then
record → diff → gate).

- `sysfs_fmt.h` / `sysfs_fmt.c` — the C reference.
- `wrappers.c` — the digest harness: a PRNG-driven op sequence over
  the formatters (`wrap_sysfs_seq`), with a 3-byte scratch every 7th
  op to exercise the -1 truncation path. Multi-draw ops hoist their
  `xnext()` calls into temporaries — C argument evaluation order is
  unspecified, and the Rust replay is left-to-right.
- `selftest.c` — table checks (hand-computed bytes + host-recorded
  /sys values) and truncation checks. No privileges needed.
- `record-host.sh` — dumps the host /sys values the table pins.
  `host-record.txt` is its output on this machine (2026-12-10).
- `rust/wrappers-rs/` — the Rust port (`src/port.rs`) + C ABI shim
  (`src/lib.rs`), with unit tests for every formatter.
- `verify-all.sh` — selftest + `rust-anything record/diff/gate`.

The kernel carries a textual copy of the port's formatters in
`kernel/src/sysfmt.rs`; the tree itself (parse/fill/enumeration) is
in `kernel/src/user.rs` beside /proc, and the guest proof is
`kernel/user/sysfstest.c`.
