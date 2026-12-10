# ports/ahci — AHCI/SATA pure model

The spec-shaped half of `kernel/src/ahci.rs`, proven behavior-identical
to an independent C reference written from the Serial ATA AHCI 1.3.1
specification and ATA8-ACS (not copied from the Rust code):

- `ahci_model.{h,c}` — the reference: CAP decode (§3.1.1), IDENTIFY
  sector count (LBA48 words 100-103 gated by word 83 bit 10, else
  LBA28 words 60-61), PRDT byte-count field (§4.2.3.3), Register-H2D
  FIS (§4.2.2), ATA model string (byte-swapped per word).
- `wrappers.c` — `wrap_ahci_seq(seed, ncases, seed2)`: a deterministic
  PRNG-driven digest over all five functions, forcing the spec edges
  (LBA48 on/off/zero-fallback, >2 TiB counts, PRDT 0/65536 wrap,
  full-range random CAP registers).
- `rust/wrappers-rs/` — the Rust port (`src/port.rs`, same logic as
  `klib/src/ahci_parse.rs`, the adopted copy the kernel runs).
- `selftest.c` — hand-computed vectors (0 failures expected).

Run `./verify-all.sh`: host selftest, then `rust-anything record`
(200 cases), `diff` (must be 200/200) and `gate`.

## What is NOT in this port

The port covers only the pure model. The kernel-side behavior —
HBA reset, BIOS/OS handoff, staggered spin-up, COMRESET recovery,
the polled DMA engine, ATAPI packet path — is proven live by
`kernel/user/blktest.c` (`/dev/sda` section + HDIO_GET_IDENTITY)
under `make run` on q35, where QEMU's AHCI controller is the device.

## Reference note

There is no `~/linux-ref` tree on this machine (the coordinator
forbade cloning Linux without asking), so there is no
`check-sources.sh` diffing harness copies against upstream. The
reference here is the spec itself plus the `HOST_CAP_*` /
`PORT_CMD_*` bit positions cross-checked against upstream
`drivers/ata/ahci.c`. NCQ, port multipliers and MSI are
deliberately out of scope: the kernel driver is single-slot polled
DMA by design (see `kernel/src/ahci.rs` header notes).
