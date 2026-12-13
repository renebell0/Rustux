# RUN-591 NOTES — evdev/input conformance (rung 94, LOTE 5)

## Docs read (before iterating any fix — rung hard rule)
- `~/linux-ref/include/uapi/linux/virtio_input.h` (v7.4-rc3):
  `VIRTIO_INPUT_CFG_ID_NAME=0x01`, `ID_SERIAL=0x02`, `ID_DEVIDS=0x03`,
  `PROP_BITS=0x10`, `EV_BITS=0x11`, `ABS_INFO=0x12`. No KEY_BITS/LED_BITS.
- `~/linux-ref/drivers/virtio/virtio_input.c` (v7.4-rc3): per-type
  bitmaps come from `EV_BITS` (0x11) with subsel = event type
  (`virtinput_cfg_bits(vi, VIRTIO_INPUT_CFG_EV_BITS, EV_KEY/EV_REL/
  EV_ABS/EV_MSC/EV_SW/EV_LED/EV_SND, ...)`); `EV_REP` is probed the
  same way and the bit set iff size > 0; `ABS_INFO` (0x12) takes
  subsel = axis (`virtinput_cfg_abs`); name/devids via ID_NAME /
  ID_DEVIDS; `input_register_device` always sets EV_SYN in evbit.
- `~/linux-ref/Documentation/input/input.rst` + `input_uapi.rst`
  (evdev uAPI surface); `drivers/input/evdev.c` ioctl dispatch
  (`evdev_ioctl_handler`: EVIOCGRAB, EVIOCGKEYCODE, EVIOCGKEY,
  EVIOCSFF mask size).

## Rebase 021d3d5 -> upstream/main 03994eb (2026-12-12 ~21:5x -03)
- Base verified: `git fetch upstream` -> 03994eb; fork/main == 03994eb.
- 3 commits rebased: dd409ad5 (impl), 37aa690f (LED u16 fix),
  f4cc0137 (docs). Conflicts: Makefile (USER_ELFS/mkinitrd union),
  kbd.rs (HEAD's run-620 pointer ring PEV + my stamped ev_pop),
  user.rs x9 (two-node evdev: HEAD's event1/rdev dispatch +
  my stamped records + EVIOCGRAB), virtio.rs x7 (HEAD's
  multi-device VinDev probe + my config reads + typed drain),
  docs x7 (HANDOVER/README/cve-matrix/cves-addressed union).
- Resolution script: /tmp/resolve_evdev_rebase.py (+ /tmp/resolve_docs.py).
  Lesson: `git checkout -m` re-splits hunks finer than the rebase
  did (ours/theirs labels); the script's regex + anchors had to
  follow the restored spans. Also: a resolver must end its
  replacement with exactly one trailing newline or the next line
  joins onto it (caught + fixed before `git add`).
- Semantic re-verification post-rebase:
  - lstest floor: initrd gains evtest (1 record) on main's 105 ->
    floor 105 -> 106 (`cmp $106, %ebp`, `jae` floor, still valid).
  - No hard-coded fds: evtest opens /dev/input/event0 by path;
    no fd numbers in the rung's user.rs arms.
  - user.rs arms intact: EVIOCGNAME per-node (event0 device name,
    event1 "Rustux virtio tablet"), EVIOCGRAB event0-only,
    ev_pop_for/ev_len_for rdev dispatch, evdev_fill/wake stamped.
  - virtio: probe_one keeps HEAD's kbd/ptr classification + ABS
    scaling; drain keeps typed KBD passthrough + trailing SYN.

## Corrections found during the rebase (folded into dd409ad5)
1. HEAD's probe_one reintroduced the wrong name select `0x08`
   (run-620 copied the run-279 bug) -> fixed to `0x01` in both
   modern and legacy arms. This rung's fix #5 stands.
2. My pre-rebase KEY_BITS `0x12` / LED_BITS `0x16` selects were
   WRONG vs the v7.4-rc3 header/driver: `0x12` is ABS_INFO, and
   per-type bitmaps come from EV_BITS (0x11) + subsel. Replaced
   `VinCfg`/`vinput_caps` with `vinput_caps_read` (+ modern/legacy
   wrappers): name 0x01, devids 0x03 subsel 0..3, evbits built
   driver-style (EV_SYN always set, one EV_BITS probe per type,
   bit set iff size > 0), keybits EV_BITS subsel EV_KEY, ledbits
   EV_BITS subsel EV_LED. Fallbacks unchanged (PS/2 keybits,
   LED [0x07,0], id virtio defaults). Caps installed for KBD
   devices only; the tablet leaves keyboard caps alone.
   Safety net: evtest accepts either the virtio id or the PS/2
   fallback, and a size-0 read falls back per bitmap — the gate
   arbitrates the real QEMU answers.
3. Port docs updated to the driver-correct selects
   (ports/evdev/README.md table, check-sources.sh).
4. verify-all.sh fmt regions updated: kbd.rs split in two around
   main's PEV block (proven unformatted on upstream/main itself
   via rustfmt on the main-tree extract — pre-existing, not this
   rung's); virtio.rs region is now the caps helpers
   (vin_cfg_legacy .. scale_abs).

## Port gate (post-rebase, 2026-12-12)
- `./check-sources.sh`: provenance declared, no linux-ref needed.
- `python3 diff.py`: cases 528 ops, 470 outputs, diff 470/470 PASSED.
- `./verify-all.sh`: diff PASSED, evtest.c syntax clean
  (-Wall -Wextra), fmt clean on all 3 regions (2x kbd.rs, 1x
  virtio.rs). Port gate: PASSED.

## Kernel gate (pending — build lock)
- Slots shared across lots 3/4/5/6, 2 total. Status at rebase time:
  slot 1 bitmap-alloc, slot 2 perf-sampling (both taken).
- qemu/mtools/OVMF verified present (coordinator 2026-12-12
  ~21:50 -03): /usr/bin/qemu-system-x86_64, /usr/bin/mformat,
  /usr/share/ovmf/OVMF.fd. No apt-get re-run.
- To run: MEMORY-JANITOR cycles, acquire lock, cargo test -p klib,
  cargo clippy --target x86_64-unknown-uefi, make build, make run
  (boot PASS exit 33, evtest exit(0), frames X -> X, residuals).

## Ledger
- Regenerated after rebase: 843 unique CVEs (842 + CVE-2026-143398 NEW).
- README counts updated to 843 (both the flat-ledger line, which
  main duplicates, and the two "Every rung" rows).
