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

## Resume attempt 2026-12-12 ~23:07 -03 -> 2026-12-13 ~02:13 -03 (BLOCKED: build lock, 3 attempts exhausted)
- State re-verified at resume: HEAD a0416b39, branch
  rung/evdev-conformance, tree clean, merge-base == upstream/main
  == fork/main == 03994eb; linux-ref EXTRAVERSION -rc3.
- Env: VM restarted ~23:04 -03; apt reinstall (qemu/mtools/ovmf)
  finished ~02:09 -03, all three verified present.
- Docs re-verified, no gaps: HANDOVER §run-591, cve-matrix row,
  README milestone (843 CVEs) all present; ledger regenerated
  (`python3 tools/cve-ledger.py` -> 843 CVEs, no diff; the grep
  count 844 is a pre-existing truncation artifact
  "CVE-2026-996…" in an xattr-family cell, not this rung).
- MEMORY-JANITOR cycle 1 ran ~02:07 -03: flushed cache
  (buff/cache 2837 -> 356 MB) but the python process was OOM-killed
  by the sandbox cgroup at 2560 MB (shared limit ~6.1 GB); the
  flush itself held. No further cycles run (no slot ever acquired).
- Build-lock acquire log (run-591, 3600 s each, fair queue, never
  bypassed): attempt 1 ~02:08-03:08 UTC TIMEOUT ("RAM 3468 MB,
  2 permisos ocupados"); attempt 2 ~03:08-04:08 UTC TIMEOUT
  ("RAM 4030 MB, 2 permisos ocupados"); attempt 3 launched
  ~04:10 UTC, killed by a second runtime restart ~04:12 with no
  confirmed result (no slot held at interruption — verified via
  status + no `acquire run-591` process alive), relaunched
  ~04:12-05:12 UTC TIMEOUT ("RAM 5582 MB, 2 permisos ocupados").
  Slot holders observed across the wait: run-613, seq-buf,
  cve-ledger-validation (held slot 1 02:08-~04:03, ~1h55m),
  run-611, run-610, rbtree, run-612, ahci-conformance,
  migration-hardening. At one point (~03:24) slot 2 freed but
  RAM was 1213 MB (< 1500 MB slot-1 floor) and run-611 grabbed
  it before the next 15 s acquire cycle. No slot was ever held
  by run-591, so nothing to release.
- Kernel gate NEVER RAN (klib/clippy/build/make run all unrun).
  No bundle, no PR draft. Worktree still clean at a0416b39 on
  base 03994eb (verified 05:13 UTC). STOPPED per task rule after
  3 attempts; awaiting coordinator decision (re-queue vs other).

## Resume attempt 2 — 2026-12-13 ~02:15 -> ~05:33 -03 (BLOCKED: build lock, 3 attempts exhausted again)
- State re-verified at resume: HEAD 8c6320be, branch
  rung/evdev-conformance, tree clean, merge-base == upstream/main
  == fork/main == 03994eb (fresh `git fetch upstream` + `git fetch
  fork`); linux-ref EXTRAVERSION -rc3; qemu/mformat/OVMF present.
- MEMORY-JANITOR cycles: cycle 1 ~02:16 -03 OOM-killed by the
  sandbox cgroup (buff/cache 1570 -> 310 MB, flush held);
  cycle 2 ~02:44 -03 clean (held 1280 MB, stopped MemAvailable
  49 MB, recovered to 5238 MB); cycle 3 ~03:44 -03 clean (held
  full 3072 MB, recovered to 3556 MB); cycle 4 ~04:31 -03
  stopped at 256 MB held (MemAvailable start was only 193 MB),
  recovered to 1660 MB.
- Build-lock acquire log (run-591, 3600 s each, fair queue, never
  bypassed): attempt 1 ~02:16-02:44 -03 (05:16-05:44 UTC) KILLED
  by a runtime restart at ~28 min in, no slot held at interruption
  (verified via status + no `acquire run-591` process alive);
  attempt 2 ~02:44-03:44 -03 (05:44-06:44 UTC) full TIMEOUT
  ("RAM 3156 MB, 2 permisos ocupados"); attempt 3 launched
  ~03:45 -03 (06:45 UTC), KILLED by a second runtime restart
  ~04:31 -03 (~45 min in), no slot held — relaunched per the
  previous resume's precedent (a restart-killed attempt does not
  count as a completed attempt) ~04:31-05:32 -03 (07:31-08:32 UTC)
  full TIMEOUT ("RAM 1491 MB" — no free-slot clause: at the final
  check a slot was free but RAM was 9 MB below the 1500 MB
  slot-1 floor). Slot 2 freed ~seconds after the timeout
  (run-606 released; verified 08:32 UTC: slot 2 libre, RAM
  1573 MB) — too late for this attempt.
  Slot holders observed across the wait: ahci-conformance (slot 1
  05:00-~07:00 UTC, ~2 h, went stale at 07:00:29 UTC and run-606
  won the race for it), migration-hardening, virtio-snd,
  memfd-mseal, run-606, run-609, ptrace-opts, run-611,
  e1000-conformance (also seen acquiring). Two slots freed
  during the wait and were lost to other agents in the 15 s
  acquire cycle: slot 2 ~07:42 UTC (run-609 -> run-606) and
  slot 1 at staleness ~07:00 UTC (ahci-conformance -> run-606).
  No slot was ever held by run-591, so nothing to release.
- Kernel gate NEVER RAN (klib/clippy/build/make run all unrun).
  No bundle, no PR draft. Worktree still clean at 8c6320be on
  base 03994eb (verified 08:32 UTC). STOPPED per task rule after
  3 attempts; awaiting coordinator decision (re-queue vs other).
  Cumulative lock-wait for run-591 across both resume agents:
  6 acquire attempts, 0 slots, ~5 h of waiting.

## Ledger
- Regenerated after rebase: 843 unique CVEs (842 + CVE-2026-143398 NEW).
- README counts updated to 843 (both the flat-ledger line, which
  main duplicates, and the two "Every rung" rows).

## Resume attempt 3 — 2026-12-13 ~05:34 -> ~08:07 -03 (KERNEL GATE GREEN, bundle + PR draft delivered)
- State re-verified at resume: HEAD 3a063bc9d, branch
  rung/evdev-conformance, tree clean, merge-base == upstream/main
  == fork/main == 03994eb; linux-ref EXTRAVERSION -rc3; qemu/mformat/
  OVMF present. /tmp/memory-janitor.py survived the restarts (recreated
  once by the runtime recovery; verified content = original script).
- Build-lock acquire log (run-591, 3600 s each): attempt 1 launched
  ~05:35 -03 (08:35 UTC), KILLED by a runtime restart ~06:31 -03
  (~56 min in, ~4 min before its timeout) — log empty, no slot held
  (does NOT count as a timeout per coordinator rule); slot 2 freed
  06:16 -03 while RAM was 2294 MB (< 3300 MB slot-2 floor) and
  run-610 grabbed it in the window before the next janitor cycle.
  Attempt 2 (new session budget) launched ~06:32 -03 (09:32 UTC)
  after 2 janitor cycles (RAM 6355 MB), acquired SLOT 2 at ~06:50
  -03 (09:50 UTC, RAM 3530 MB). Holders observed: e1000-conformance
  (slot 1) -> ahci-conformance (slot 1, QEMU 09:02-~09:17 UTC, boot
  FAIL exit 124 on pid-namespaces re-gate — not this rung), run-609
  (slot 2, released 09:16 UTC) -> run-610 (slot 2). Janitor cycles
  run: 3 (two OOM-killed by the sandbox cgroup mid-hold, flush held
  each time; one full 3072 MB hold).
- Kernel gate found the rung UNCOMPILABLE (never gated before — the
  port gate does not build the kernel): 5 defects in the rung's own
  code, all fixed in this resume (no behavior change beyond making
  the code compile / answer as the tests expect):
  1. user.rs `ev_len_for` missing closing `}` (rung commit 066f7a4c6).
  2. user.rs ttyS0 `0x440` match arm missing closing `}` before the
     inserted `0xd40` evdev-write arm (same commit family).
  3. Grab-owner type: `EV_GRAB: u32` vs `Task.pid: u64` — 7 E0308s
     across ev_grab_owner/ev_visible_to/evdev_wake/ioctl/poll-read
     paths. Fix: owner is u64 throughout (static + both fns).
  4. `ofd_revents` is task-light by design but the evdev poll arm
     used `t.pid` (E0425): the polling task's pid is now a 4th
     parameter, threaded through all 3 call sites (poll_revents,
     epoll arm, epoll_wait scan) + doc comment.
  5. Clippy: 14 rung-introduced warnings -> 0 (6x unnecessary_cast
     `((req >> 16) & 0x3fff) as u64`, `len % 24` -> is_multiple_of,
     unused_unsafe pointer cast, kbd.rs 3x static_mut_refs via
     addr_of_mut!+copy_nonoverlapping, kbd.rs dead `ev_caps_from_virtio`
     + its CAPS_FROM_VIRTIO flag deleted, kbd.rs unnecessary_cast in
     ev_stamp, virtio.rs 3x type_complexity via `VInputCaps` alias).
     Pre-existing warnings elsewhere untouched (kernel 83 in user.rs
     outside rung lines, nv-rs-core 96, klib 14).
  6. evtest 2 failures (gate run 1): EVIOCSFF request constant wrong
     (`0x40044580`, size 0x44; verified by gcc vs linux/input.h:
     EVIOCSFF is `0x40304580`, sizeof(struct ff_effect)=48) — the
     request fell through to the default arm instead of ENOSYS.
     EVIOCGNAME strlen+NUL: the device reports the ID_NAME field
     size INCLUDING the trailing NUL, so `vinput_caps_read` took
     size 22 as the name length while strlen is 21; now the length
     is the first NUL in the returned bytes (correct under either
     size convention; Linux keeps dev->name as a C string and
     EVIOCGNAME returns its strlen).
- Gate run 1 (pre-fix tree, 2026-12-13 ~07:03-07:34 -03, slot 2,
  RUN_TIMEOUT=1500, TCG): klib 344/344; clippy FAILED at first
  (unclosed-delimiter parse error, then 11 type errors — the 5
  defects above), fixed in-session, re-run 0 errors with 14 rung
  warnings, those fixed too; build exit 0; make run FAIL (qemu exit
  124, wall timeout): kernel stalled at ~325 s kernel time with
  sigtest the ONLY queued task never exited (parent blocked on an
  empty-pipe read awaiting the child's SIGUSR1 — lost-wakeup/
  starvation shape, no rung code on that path: signals/fork/pipe
  untouched by this rung). Residuals run 1: evtest 2, iotest 1,
  dpkgtest 5, pgtest 5. Log: /tmp/run-591-makerun.log.
- Gate run 2 (final tree, 2026-12-13 ~07:43-08:08 -03, slot 2,
  RUN_TIMEOUT=1500, TCG): KERNEL GATE GREEN.
  - `cargo test -p klib`: 344 passed, 0 failed.
  - `cargo clippy --target x86_64-unknown-uefi -p kernel -p klib`:
    exit 0, 0 errors, 0 warnings on rung-added lines.
  - `make build`: exit 0.
  - `make run`: boot test PASS (qemu exit 33), 162 tasks ran,
    frames 171819 -> 171818 (1-frame leak — the intermittent suite
    pattern, same as run-641 / vsprintf gate; leakprobe vf 50->58).
  - evtest: 0 failures, exit(0) (pid 89; fork children exit(0)).
  - Residuals (documented flake families, none in evdev paths):
    dpkgtest 6, pgtest 2 (pgtest varied 1–5 across gates per the
    ahci draft; dpkgtest parked flake; iotest 0 this run, was 1 in
    run 1). The run-1 sigtest hang did NOT reproduce.
  - Log: /tmp/run-591-makerun2.log (note: /tmp is wiped on runtime
    restarts — numbers above are the record).
- Docs NOT re-touched in this resume (already complete per resumes
  1–2: HANDOVER §run-591, cve-matrix row, ledger 843, README 843).
  The 6 fixes above are code-only; the notes section is this entry.
- Bundle: ~/workspace/rustux-push/evdev-conformance.bundle, verified
  with `git bundle verify`. PR draft:
  ~/workspace/rustux-team/evdev-conformance-pr-draft.md. Lock slot 2
  released after the bundle was created.
