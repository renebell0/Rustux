# ports/uart-16550 — 16550 UART pure-logic port (rust-anything)

The pure computations of the 16550 UART driver, verified
record → port → diff → gate with rust-anything 5.2.0.

## What lives here

- `uart16550.c` — C reference for the pure functions, written from the
  PC16550D datasheet tables (the record for this rung). `~/linux-ref`
  does not exist on this machine and the task forbids cloning Linux
  without the coordinator, so there is no upstream `drivers/tty/serial`
  tree to diff against; the datasheet tables (divisor formula,
  IIR/FCR encodings, LCR/MSR layouts) are the record instead, grounded
  by web search against the Ralf Brown interrupt list / HelpPC 8250
  tables. The register I/O, FIFOs and IRQ plumbing live in
  `kernel/src/uart.rs` and are verified under QEMU (COM2 loopback
  self-test + `uarttest`), not here.
- `rust/uart-16550-rs/` — the rust-anything bridge crate (`src/port.rs`
  is the port, `src/lib.rs` the C ABI, `cases.jsonl` the recording).

## Functions ported

- `uart_divisor(baud)` — divisor = (1843200 + 8·baud) / (16·baud);
  0 when the rate is 0 or unachievable, 1 clamped above the 115200
  maximum. u64 math in both C and Rust, so the function is total —
  the first recording caught the u32 version crashing with SIGFPE
  on baud = 2³¹ (16·baud wraps to 0); the fix landed in the C
  reference, the Rust port, and `kernel/src/uart.rs::set_baud` alike.
- `uart_baud_from_cflag(cflag)` — termios CBAUD code → baud;
  0 = B0 hangup, −1 = unmapped code.
- `uart_iir_decode(iir)` — IIR → 0 none / 1 modem / 2 THRE /
  3 received-data / 4 line-status / 5 RX timeout.
- `uart_lcr_build(data_bits, parity, stop_bits)` — LCR byte,
  out-of-range inputs clamped like the kernel's `set_line`.
- `uart_tiocm_from_regs(mcr, msr)` — Linux TIOCM_* bits from MCR+MSR.

## Reproduce

```sh
rust-anything record rust/uart-16550-rs --count 200 --inputs edge-inputs.jsonl
rust-anything build rust/uart-16550-rs
rust-anything diff rust/uart-16550-rs
rust-anything gate rust/uart-16550-rs
```

`edge-inputs.jsonl` pins the edges the generator might miss:
exhaustive IIR bytes (0–255), every CBAUD code, standard + extreme
bauds, the LCR matrix corners, and the TIOCM MCR/MSR pairs.

## Last gate (2026-12-10, rust-anything 5.2.0)

- 1073/1073 recorded cases match, exact comparison, 0 errors.
- Gate: fmt, clippy, cargo test (5 tests, 22 assertions), unsafe
  audit, lockfile, size 1.2x, literals, runtime, spawns, recording,
  coverage, API, behavior — all pass.
