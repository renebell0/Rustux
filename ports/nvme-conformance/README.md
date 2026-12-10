# ports/nvme-conformance — NVMe pure-arithmetic port (run-586, rung 90)

The kernel driver (`kernel/src/nvme.rs`) is already a working NVMe
driver (admin + I/O queues, MSI-X, multi-namespace, TRIM/flush).
This rung's conformance work is the ABI around it, and this port
covers the driver's pure arithmetic so the record → diff → gate
loop can prove it without a boot:

| function | kernel formula |
| --- | --- |
| `nvme_dbl` | doorbell offset `DBL + (2*qid+cq)*(4<<dstrd)` |
| `nvme_dbl_val` | doorbell ring value `tail % size` |
| `nvme_dsm_ranges` | DSM ranges per command, `(rem/1024).clamp(1,128)` |
| `nvme_dsm_cmds` | DSM commands for `nsec` sectors (overshoot included) |
| `nvme_wz_cmds` | Write Zeroes commands for `nsec` sectors (65536/cmd) |
| `nvme_rw_cmds` | read/write commands for `count` sectors (BATCH=8) |
| `nvme_cq_decode` | completion DW3 → `{cid, phase, status field}` |
| `nvme_lbads` | LBA data size `1<<min(ldsf,15)` |
| `nvme_ioctl_kind` | ioctl-number classification (Linux + legacy) |

`ref_nvme.c` is the C reference (with a `NVME_REF_MAIN` selftest:
38 fixed vectors). `rust/wrappers-rs` is the rust-anything port
(`src/port.rs`, `#![forbid(unsafe_code)]`); `cases.jsonl` is
recorded from the C original with `rust-anything record`
(`--count 200` generated per function plus the edge cases in
`oracle-inputs.jsonl`).

Run: `./verify-all.sh` (source check → C selftest → oracle diff →
build → diff → gate). `oracle.py` is the independent Python oracle
(2781 cases vs the C reference, 0 mismatches) — the rung-97 pattern
that runs without the build lock.

## What the rung changed in the kernel (run-586)

- Passthrough ioctls accept the real Linux numbers
  `0xC0484E41` / `0xC0484E43` (`_IOWR('N', 0x41/0x43, 72B)`,
  verified against `/usr/include/linux/nvme_ioctl.h`) alongside the
  legacy Rustux spellings `0x41B5` / `0x41B7` — real nvme-cli
  binaries got ENOTTY before this rung.
- New ioctls: `NVME_IOCTL_RESET` / `SUBSYS_RESET` (`0x4E44` /
  `0x4E45`, full disable → enable cycle with the I/O pair
  re-created and namespaces re-bound), `RESCAN` (`0x4E46`),
  `ID` (`0x4E40`, returns the nsid).
- The passthrough `result` field now carries CQE DW0 (Linux:
  `*result = nvme_req(req)->result`) — Get Features returns its
  value instead of 0.
- Write Zeroes (opcode `0x08`) + `BLKZEROOUT` (`0x127F`).
- Probe validates `CAP.MQES` and `CSTS.CFS` (fatal status).
- Shutdown notification (`CC.SHN`, §7.6.2) on reboot and on the
  suite exit.
- Bug fix: `IO_CMD` forced nsid `d+1` (disk index + 1) instead of
  the bound `NSID[i]` — wrong whenever a namespace is skipped.

`kernel/user/nvmtest.c` grows 14 checks (35 total): legacy
numbers, ID, Get Log Page (error log), Get Features result, DSM +
FLUSH via `IO_CMD`, RESCAN, RESET + re-probe, BLKZEROOUT roundtrip
on the lba-128 scratch sector (the MBR gap; blktest owns lba 64).
