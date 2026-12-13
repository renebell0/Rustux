# ports/virtio-snd — differential port of the PCM engine

Verifies `klib/src/snd_pcm.rs` (hw_params refine + PCM runtime state
machine) against an independent C reference, case by case, with
rust-anything: `record` → `build` → `diff` → `gate`.

## Layout

- `wrappers.c` — the C reference (top half: refine + runtime, written
  from the ALSA UAPI (`sound/asound.h`) and the OASIS virtio-snd spec)
  + the digest harness (bottom half: seeded caps/request/op-sequence,
  FNV-1a over every observable output). No Linux tree is involved:
  `~/linux-ref` does not exist on this machine and the coordinator
  forbade cloning it, so the reference is spec-derived and
  `check-sources.sh` says so instead of diffing against it. The
  reference lives inside the unit file on purpose: rust-anything's
  size check counts only the unit, so a split-out reference would
  read as a 5x Rust bloat that is not there.
- `selftest.c` — fixed expectations for the C reference (24 checks).
- `rust/wrappers-rs/` — the Rust port. `src/snd_pcm.rs` is a
  byte-identical copy of the real klib module (verified by
  `check-sources.sh`); `src/port.rs` reproduces the harness.
- `check-sources.sh`, `verify-all.sh` — same shape as
  `ports/lib-kfifo/`.

## Run

```sh
./verify-all.sh
```

## Coverage notes

- The diff covers refine (all masks/intervals/ceilings) and the full
  runtime op sequence (prepare/start/write/read/hw_advance/pause/
  drain/stop/rewind/forward/xrun/reset/resume/sw_params/hw_free).
- It does NOT cover `snd_pcm_status`/`sync_ptr` packing (pure
  functions of folded fields; klib tests + `sndtest` cover them) or
  the virtio transport and ring I/O (device I/O; `make run` covers it).
