# perf-sampling port

Pure ring-buffer + sample-record logic for `perf_event_open`
sampling mode (run-572, rung 98). The kernel side
(`kernel/src/user.rs`, `perf_*` helpers) uses the same
decision logic as this port — same rules, same tests.

## What it covers

- `PERF_RECORD_SAMPLE` encoding: header + fields in uapi order
  (IP, TID, TIME, ADDR, ID, STREAM_ID, CPU, PERIOD), plus a
  trailing ID when `sample_id_all`.
- `PERF_RECORD_LOST` encoding (`{type=2, size=24, id, lost}`).
- The mmap ring protocol (wrap-with-zero-gap): records never
  straddle the ring end; a straddling record wraps the head to
  the next ring start and the skipped gap is zeroed, so the
  reader (which skips an all-zero header to the next boundary)
  never misparses stale bytes. A record that does not fit even
  after wrapping is dropped and counted as lost.
- `perf_event_mmap_page` init (version=1, size=4096,
  data_offset=4096, data_size=pages*4096).

## Ground truth

uapi/linux/perf_event.h on this host — see
`host-record.txt` (struct offsets, sample bits, record types,
ioctl numbers). The live host oracle could NOT run:
`perf_event_open` returns EACCES here
(`perf_event_paranoid=4`, read-only sysctl), so the record
leg is the header, not a live kernel. The exact Linux
wrap-vs-drop corner at the ring end could not be verified
live and is `needs_validation`; the observable behaviour
(records contiguous, lost accounting, no wedge) is identical
either way.

## Layout

- `perf_ring.h` / `perf_ring.c` — C reference.
- `selftest.c` — fixed table checks (exact record bytes, ring
  rules, mmap-page init, wrap + lost round-trips) + uapi
  offset asserts.
- `wrappers.c` — digest harness `wrap_perf_seq(seed, nops, seed2)`
  (PRNG op sequence over the ring).
- `rust/wrappers-rs/` — Rust port (`src/port.rs`, same logic) +
  rust-anything bridge.
- `record-host.sh` — regenerates `host-record.txt`.
- `verify-all.sh` — selftest + record/diff/gate.

## Run

```sh
./verify-all.sh   # selftest + rust-anything record/diff/gate
```
