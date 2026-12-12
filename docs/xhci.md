# xHCI USB host controller — design (run-592)

First step of the USB stack: without the host controller there is no
enumeration, no HID, no storage. This rung brings the controller up far
enough to run commands and read their completions — the exact shape
Linux's `drivers/usb/host/xhci.c` needs before any device work can
start. No device enumeration, no transfer rings, no class drivers yet;
those are follow-up rungs on top of this one.

## Oracle

Register layout and TRB formats follow the xHCI specification (rev
1.0/1.1/1.2 — the fields used here are stable across them),
cross-checked against the EDK2 `XhciReg.h` header and Linux
`drivers/usb/host/xhci.h` + `xhci-caps.h` + `xhci-ext-caps.h` at
`~/linux-ref` v7.4-rc3. Record/diff
(`~/workspace/rustux-team/xhci-gate3-record-diff.log`, generator
`xhci-record-gen.py`, C oracle `xhci-record.c`): the header
constants and register structs are extracted mechanically from the
tree, the Rust pure functions are extracted verbatim from
`kernel/src/xhci.rs`, and both sides print byte-identical output
(TRB encode/decode, 260-enqueue ring walk, completion-event parse,
cap parse on three images, ERST/ERDP, register offsets via
`offsetof`, command/status bits). Both controls caught: mutating
`TRB_CMD_NOOP` 23→8 changes the No-Op control word, and mutating
the DBOFF mask back to `!0x1f` changes `caps_img3` — the exact
deviation the record found (pre-fix `parse_caps` masked DBOFF with
`!0x1f`; Linux `DBOFF_MASK` is `GENMASK(31, 2)`, fixed to `!0x3`;
QEMU's DBOFF is 0x1000 either way, so the live proof is unchanged).
The live proof is QEMU's `qemu-xhci` model (PCI 1b36:000d, class
0x0c0330) answering real commands.

## Bring-up order (xHCI 4.2)

1. Find the function by PCI class code (`pci::find_class(0x0c0330)`),
   not vendor/device — any xHCI controller answers. Decode the 64-bit
   BAR0, validate it is device memory via the caller's `is_mmio`
   probe, enable MEM + bus-master.
2. Read the capability registers in one pass of 32-bit volatile reads
   (`read_caps`). Byte reads are wrong here: QEMU's xhci answers
   1-byte capability reads with only the low byte of the aligned
   dword (and 0 at unaligned offsets), so byte reads decode a phantom
   controller — CAPLENGTH right, HCIVERSION 0, MaxPorts 0 (observed
   live; the first bring-up attempt hit exactly this). The spec's
   capability registers are dword-addressed except CAPLENGTH/
   HCIVERSION, so dwords are correct everywhere.
3. Stop + reset (RUN=0, wait HCHalted, HCRST=1, wait CNR=0), all with
   bounded spins — a dead device returns false instead of hanging
   the boot.
4. Program CONFIG (MaxSlotsEn), DCBAAP (device-context array, plus a
   scratchpad array when the controller asks for one — refused above
   32 buffers), CRCR (command ring + initial cycle state), and
   interrupter 0's ERST/ERDP (one 256-TRB event segment), then RUN +
   INTE.
5. Prove the rings with real commands: a No-Op command, then Enable
   Slot (returns a slot id in the completion event) and Disable Slot
   to hand it straight back — the slot is never left allocated, so
   this rung owns no device state.

## Rings

One page each (256 TRBs, 16 B each). The command ring's last slot is
a Link TRB (type 6, TC=1) back to the ring base; the producer cycle
flips — and the link TRB's cycle bit toggles with it, exactly like
Linux's `inc_enq` — each time the enqueue pointer wraps. The event
ring is a plain single-segment ring; the consumer cycle flips on wrap.
This rung submits one command at a time and waits for its completion
event before submitting the next, so the producer can never lap the
consumer and the wrap path is structural (exercised by the pure-logic
selftest), not load-bearing at boot.

## Interrupts

MSI-X vector 0 is wired to `apic::IRQ_XHCI` (0xf9) by `irq_selftest`
(same shape as the e1000/NVMe proofs); the handler only counts
deliveries — completions are always consumed by the phase-bit
event-ring poll, so a lost IRQ can delay nothing.

Known gap (run-592, not a gate): on QEMU's `qemu-xhci` the MSI-X
proof reads 0 deliveries (`irqs=0`, `noop=true`, receive path
false) while the ring proof itself succeeds. The completion event
arrives through the poll in every case, so nothing gates on the IRQ.
Hypotheses not yet discriminated: QEMU raises the interrupter only
on a transition our immediate ERDP+EHB consume masks, or the
interrupter-to-vector mapping differs from the e1000/NVMe shape.
Follow-up: discriminate with a second No-Op posted while the event
ring is left unconsumed, or by watching IMAN.IP before the ERDP
write.

## Device trust

Every device-written field is treated as hostile. The completion
event's command-TRB pointer is only ever checked for equality
against the TRB we posted — never dereferenced, never used as an
index. Slot ids from events are range-checked against MaxSlotsEn
before use. Capability fields that feed address math (DBOFF, RTSOFF,
CAPLENGTH) are bounded against the validated MMIO window before any
register access through them (CAPLENGTH is a u8, so the port
registers stay inside the window by construction).

## Failure semantics

A machine without an xHCI function keeps booting — `init` logs and
returns false instead of failing the run. Every failure after the
rings are programmed leaves the controller running with DMA rings
the kernel no longer tracks (the rings are kernel-lifetime pages,
never freed); the success path is the only one exercised live, and
the failure path is a boot-time one-shot. A failed bring-up also
leaves the scratchpad pages allocated mid-loop on partial failure
(bounded: at most 32 pages + 2 array pages, same one-shot class as
the other drivers' error paths).

## Files

- `kernel/src/xhci.rs` — the driver (detection, rings, selftest,
  MSI-X proof)
- `kernel/src/pci.rs` — `find_class` (class-code scan)
- `kernel/src/apic.rs` — `IRQ_XHCI` (0xf9), dispatch
- `kernel/src/cpu.rs` — IDT gate 0xf9 (32 gates)
- `kernel/src/main.rs` — selftest + `init` + `irq_selftest` calls
- `Makefile` — `-device qemu-xhci` on the `run` target only

## Live proof (run-592, inherited `make run` + smoke boot)

```
rustux: xhci: ring/TRB/cap selftest true
rustux: xhci: port 1..4 PORTSC=0x000202a0 (ccs=0 ped=0 pp=1 speed=0)
rustux: xhci: 00:04.0 ver 0x100 slots 64 ports 8 intrs 16 csz64=false spb=0 noop=true slot=1 disable=true stray=0
rustux: xhci: ports with device: 0/8
rustux: xhci: controller up true
rustux: xhci: MSI-X on (16 vectors, table @0xc000003000) -> vec 0xf8 dest-lapic 0 irqs=0 noop=true
rustux: xhci: MSI-X receive path false
```

(The quoted log is the inherited pre-rebase boot, when `IRQ_XHCI`
was 0xf8; the rebase onto b278cb2 moved it to 0xf9 — the UART rung
took 0xf8 while this rung was in flight. The proof values are
unchanged, only the vector number.)

Gate re-run post-rebase (`~/workspace/rustux-team/xhci-run.log`,
425 s wall) reproduces it on vector 0xf9 with the same values and
adds the suite verdict: `boot test: PASS (qemu exit 33)`, 156 tasks,
`frames 172224 -> 172224` zero leak.

No C userspace test: xHCI exposes no syscall surface — the
in-kernel pure-logic selftest plus the live QEMU command proof is
the verification, same convention as the other drivers (NVMe,
e1000), which likewise have no `kernel/user/*.c` test.
