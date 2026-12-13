# ports/evdev — evdev/input conformance (rung 94, run-591)

## What Linux requires, and what the base lacked

Survey against `include/uapi/linux/input.h`, `input-event-codes.h`,
the virtio "Input Device" section, and `drivers/input/evdev.c`
semantics (no `~/linux-ref` on this machine — see
`check-sources.sh`; the two port implementations are independent of
each other and of the kernel Rust):

| Area | Linux | Base (021d3d5) | This rung |
|---|---|---|---|
| Framing | every key packet ends with `EV_SYN/SYN_REPORT`; readers parse type+code+value triples | ring stored `(code, val)` only; `evdev_rec` hardcoded `EV_KEY`; no SYN ever | ring stores stamped `(sec,usec,ty,code,val)`; PS/2 pushes KEY+SYN; virtio passes its own SYN through, drain appends a trailing SYN if a batch ends mid-packet |
| Timestamps | stamped at queue time (`input_event`) | all records in one `read` shared one stamp | stamped at push from the tick clock (same monotonic source as `user::now`) |
| `EVIOCGVERSION` | driver version | ENOTTY | `0x010000` |
| `EVIOCGID` | `input_id` from the device | ENOTTY | virtio `ID_DEVID` config (bustype/vendor/product/version), PS/2 fallback `(0x11,1,1,1)` |
| `EVIOCGNAME` | device name | hardcoded PS/2 name | virtio `ID_NAME` when probed, else the PS/2 name |
| `EVIOCGBIT` | per-type capability bitmaps | ENOTTY | EV/KEY/LED/REP bitmaps from the device config (or PS/2 fallback); unknown types answer zeros; `ev > EV_MAX` → EINVAL |
| `EVIOCGKEY` | live key state (96 B) | ENOTTY | 768-bit state, set on press/repeat, cleared on release |
| `EVIOCGLED`/`EVIOCGSW` | live LED/switch state | ENOTTY | LED state (NUM/CAPS/SCROLL); switches answer zeros |
| `EVIOCGREP`/`EVIOCSREP` | `{delay, period}` ms | ENOTTY | stored pair, defaults `(250, 33)` |
| `EVIOCGKEYCODE` | scancode → keycode | ENOTTY | set-1/E0 map (bit 8 = E0); unmapped → EINVAL; `EVIOCSKEYCODE` → EINVAL (map is fixed) |
| `EVIOCGRAB` | exclusive grab per client | ENOTTY | pid-keyed grab; second grabber → EBUSY, non-owner ungrab → EINVAL, bad arg → EINVAL; stale grab reclaimed when the owner dies; grabbed-out readers see an empty queue (read/poll/FIONREAD) |
| `EVIOCGABS`/`EVIOCSABS` | abs axes | ENOTTY | EINVAL (no absolute axes) |
| `EVIOCSFF`/`EVIOCRMFF`/`EVIOCGEFFECTS` | force feedback | ENOTTY | ENOSYS (no FF device) — needs_validation |
| `EVIOCGPROP`/`EVIOCGMTSLOTS` | properties / MT slots | ENOTTY | zeros / EINVAL |
| `EVIOCSCLOCKID` | timestamp clock | ENOTTY | only `CLOCK_MONOTONIC` (1); anything else EINVAL |
| `FIONREAD` | queued `input_event` bytes | always 0 on evdev | `records * 24`, grab-aware |
| `write()` | injects events (`input_inject_event`) | silently discarded (`_ => len` sink) | whole records only (else EINVAL); EV_KEY 0..2, EV_LED 0..1, EV_SYN/EV_MSC pass; anything else EINVAL; wakes readers/pollers |
| virtio-input config | name/id/caps from config selects | name read with select `0x08` (size 0 — boot log showed an empty name); caps never queried; EV_SYN dropped, non-KEY types dropped | name select `0x01`, `ID_DEVIDS` subsel 0..3, per-type bitmaps via `EV_BITS` (`0x11`) subsel = event type (KEY/LED/...), `ABS_INFO` (`0x12`) subsel = axis; typed passthrough (KEY/MSC/LED/SYN) |

## Bugs found by the survey (fixed in the kernel)

1. **Missing `EV_SYN`** — every evdev reader that parses packets
   (libevdev, X, doom's own loop tolerates it) got bare KEY records.
2. **`FIONREAD` on evdev returned 0** while records queued.
3. **`write()` to event0 silently succeeded** and discarded bytes
   instead of injecting events.
4. **virtio name select `0x08` was wrong** — the device name came
   back empty; the right select is `ID_NAME 0x01`. (The boot log
   `virtio: input '' evq=64` in run-279 is the evidence.)
5. **No key state at all** — `EVIOCGKEY` was impossible; no grab,
   no LED state, no repeat state.

## Model conventions (where the spec leaves room)

- The ring holds 128 records (64 key packets). A PS/2 push that
  cannot fit its KEY+SYN pair drops the pair whole.
- The model clock ticks once per record pushed; the kernel stamps
  from the live tick clock, so a kernel KEY and its SYN usually
  share a tick. The C test only asserts `0 <= usec < 1e6`.
- `EVIOCGBIT`/`EVIOCGKEY`/`EVIOCGLED` return the bytes copied.
  Upstream's exact return for an oversized buffer is
  **needs_validation** (see below); callers in practice pass
  exact-size buffers, where both readings agree.
- Grab is keyed by task pid (the kernel has no per-OFD grab slot);
  two fds of one task share the grab. The C test checks EBUSY
  across a `fork`, which is the observable Linux behavior.
- `EVIOCGKEYCODE` scancode encoding is this driver's own: bit 8
  marks E0, low byte is the set-1 code (matches atkbd's layout).

## needs_validation

- `EVIOCSFF` family → ENOSYS: chosen from evdev.c's no-FF path;
  not verified against a live Linux evdev (no `~/linux-ref`).
- `EVIOCGBIT`/`EVIOCGKEY` return value with an oversized buffer
  (bytes copied vs requested length).
- Virtio `ID_DEVID` field values from QEMU (vendor `0x1af4`,
  product `0x1052`, version 1) and the device name string
  (`QEMU Virtio Keyboard` expected): asserted by `evtest` only up
  to bustype/vendor/product/version, and only if the config reads
  return data — the kernel falls back to the same defaults when
  they do not, so the test stays green either way.
- Live IRQ path: a real key through the virtio eventq into a
  blocked reader (covered in-guest by `vintest`'s QMP taps, which
  still pass unchanged).

## Gate

```
./check-sources.sh   # provenance, no linux-ref needed
./verify-all.sh      # model -> C ref diff (100%), evtest -Wall -Wextra, rustfmt
```

`cargo test -p klib`, clippy (UEFI target), `make build` and
`make run` (exit 33, `evtest` 0 failures) need the build lock and
run outside this script; see HANDOVER run-591.

## Files

- `model.py` — independent Python model + deterministic case
  generator (seed 94; directed prefix + 300 random ops).
- `ref_evdev.c` — independent C implementation of the same model.
- `diff.py` — regenerates cases, replays them through the C
  reference, requires 100% agreement.
- `cases.txt` / `expected.txt` — generated artifacts (committed).
- `verify-all.sh`, `check-sources.sh` — gate + provenance.
