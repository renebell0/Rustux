# ports/e1000-conformance — e1000 TX/RX DMA + MSI-X conformance port (run-585)

The "original" is not an upstream C file: `~/linux-ref` does not exist
on this machine, and the rung was told not to clone Linux without the
coordinator. The original is the **Intel 82574 GbE Controller Family
Datasheet rev 3.3 (Feb 2013)** itself, read verbatim through the
Mouser PDF (`http://www.mouser.com/pdfdocs/82574datasheet.pdf`):

- RCTL §10.2.5.1: EN bit 1, UPE bit 3, MPE bit 4, BAM bit 15,
  BSIZE 00b = 2048 bytes, SECRC bit 26 (FCS stripped, not DMA'd,
  not counted in the descriptor length).
- TCTL §10.2.6.1 / TIPG §10.2.6.2: spec defaults.
- TDH §10.2.6.7 / RDH §10.2.5.8: head pointers may only be written
  after a reset and before TCTL.EN / RCTL.EN; writing them while the
  function is enabled "might invalidate the on-chip descriptor
  buffers and the hardware could become unstable".
- IVAR §10.2.4.9: entry 0 = RxQ0 (bits 2:0 + bit 3 valid), entry 4 =
  Other (bits 18:16 + bit 19 valid); ICR RxQ0 = bit 20.
- TXDCTL §10.2.6.11: reserved bit 22 "must be set to 1b for proper
  operation" — the only such bit in the datasheet.
- Erratum 18 (spec update rev 4.1): clearing RCTL.EN mid-reception
  can hang the receive packet-buffer logic — Rustux never clears it.

`e1000_ref.c` encodes those tables as pure functions; `rust/` is
the rust-anything bridge + Rust port (`src/port.rs`, `#![forbid(unsafe_code)]`).
`extra-cases.jsonl` adds boundary inputs the random generator may
never hit (IVAR vectors 5/7/8, MSI-X dest 256/-1, RX len 13/14/2048/2049,
ring tails at the wrap and outside the domain).

## Gate

```
./verify-all.sh   # fmt, cargo test (3 tests / 19 assertions),
                  # unsafe/stub check, rust-anything build/diff/gate
```

Result: **531/531 recorded cases match, gate PASSED** (531 = 200
generated/fn + 31 boundary cases; `record` dropped 0).

## What the kernel changed (same formulas, typed arguments)

`kernel/src/e1000.rs` gained the pure helpers `rctl_val`,
`tctl_val`, `tipg_val`, `ivar_val`, `rx_desc_ok`, `msix_msg`,
`tx_cmd`, and the fixes they pin down:

1. `tx_once` clears TCTL.EN before reprogramming TDBAL/TDLEN/TDH
   (was: TDH=0 written every frame with EN already set — the §10.2.6.7
   violation) and programs TXDCTL bit 22.
2. `rx_init` programs RDBAL/RDLEN/RDH only on first arm
   (`RX_ARMED`, cleared by `reset()`); later calls re-add descriptors
   through RDT only (was: RDH=0 rewritten every selftest with RCTL.EN
   set — the §10.2.5.8 violation).
3. RCTL gains SECRC (was: FCS DMA'd and counted in descriptor length).
4. IVAR gains the Other-cause entry (was: only RxQ0 mapped, so the
   OTHER causes unmasked in IMS could never raise an MSI).
5. Every RX repost goes through `rx_repost` (DD clear + SeqCst fence
   before the RDT advance — the RX mirror of the fence tx_once already
   puts before TDT).
6. `kernel/user/e1kctest.c` proves the wire effects from userspace
   (TX DMA via /proc/net/dev deltas, RX at boot, MSI-X via
   /proc/interrupts vector 243).

## What was verified conformant without change

- `pci::msix_set` writes addr/data before the vector-control word
  (masked-first order); `msix_enable` sets MSI-X enable + function
  mask off + INTx disable.
- TDBAL 16-byte / TDLEN 128-byte / RDBAL 16-byte / RDLEN 128-byte
  alignment: TX page + RX ring/buffers come from `alloc_frames`
  (4 KiB-aligned), N_TX*16 = 128, N_RX*16 = 1024.
- `on_irq` reads ICR (read-to-clear) to acknowledge causes.
- RCTL never cleared after enable (erratum 18 avoidance).
