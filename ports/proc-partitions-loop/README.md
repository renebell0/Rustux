# proc-partitions-loop — run-625 record/diff leg

Rust port of the /proc/partitions loop-device name rule, pinned
against upstream with rust-anything 5.2.0 (`~/linux-ref`,
torvalds/linux HEAD b3b75d4f1).

## Upstream contract

- `drivers/block/loop.c:2012`: `sprintf(disk->disk_name, "loop%d", i)`
- `block/genhd.c` `show_partition`: header
  `"major minor  #blocks  name\n\n"`, row
  `"%4d  %7d %10llu %pg\n"` (major, minor, sectors >> 1, name).

## What it proves

The run-625 fix in `kernel/src/user.rs` (loop branch of the
`partitions` arm) builds exactly the upstream name bytes:
`nm[..4] = "loop"`, `nm[4] = '0' + i`, `&nm[..5]` — no panic
(the old `nm[..5].copy_from_slice(b"loop")` mismatched 5 vs 4)
and no NUL inside the name (a bare `nm[..4]` fix would emit
`"loop\0N"` through the length-based `SeqBuf::putmem`). The
wrappers return an FNV-1a digest over the snprintf return value
plus the whole junk-filled (0xA5) output buffer, so any byte-level
deviation — including a NUL at index 4 — changes the digest.

`verify-all.sh` runs: sentinel check (`check-sources.sh`) → C
selftest → `rust-anything record --inputs inputs.jsonl --count 100`
→ `build` → `diff` → `gate`.

## Result (run-625)

Record 153 cases (28 `wrap_loop_name`, 125 `wrap_part_row`),
diff exact 153/153, gate passed (fmt, clippy, cargo test 2 tests
/ 4 assertions, unsafe, lockfile, ported, size 0.9x, literals,
runtime, spawns, tests, error cases, panics, build, recording,
coverage, api, behavior; held-out skipped — C ABI port).
