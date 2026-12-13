# RUN-588 NOTES — virtio-snd/ALSA conformance (rung 93, run-588)

Branch: `rung/virtio-snd`, worktree `~/workspace/rustux-team/virtio-snd`.
Base: upstream/main `03994eb` (verified 2026-12-12 21:32 -03; rebase done
2026-12-12 ~21:45 -03, 6 commits, merge-base == upstream/main).

## Docs read (subsystem documentation — before iterating any fix)

1. **ALSA UAPI, host `/usr/include/sound/asound.h`** (verified present on
   this machine). What it says must happen:
   - The PCM ioctls are the `'A'` family: `SNDRV_PCM_IOCTL_HW_REFINE`
     `_IOWR('A', 0x10, struct snd_pcm_hw_params)`,
     `HW_PARAMS` 0x11, `WRITEI_FRAMES` `_IOW('A', 0x50, struct snd_xferi)`,
     `READI_FRAMES` `_IOR('A', 0x51, struct snd_xferi)`; the full family
     (HW_FREE/SW_PARAMS/STATUS/DELAY/HWSYNC/SYNC_PTR/PREPARE/RESET/START/
     DROP/DRAIN/PAUSE/REWIND/RESUME/XRUN/FORWARD/CHANNEL_INFO) is defined
     in the same header.
   - `snd_pcm_hw_params` carries masks (access/format/subformat) and
     intervals (channels/rate/period_time/period_size/period_bytes/
     periods/buffer_time/buffer_size/buffer_bytes/tick_time); refine
     intersects the user request with the device caps, params commits it.
   - The runtime state machine is OPEN → SETUP → PREPARED → RUNNING →
     (XRUN/DRAINING/PAUSED); ioctls in the wrong state answer EBADFD,
     playback over-consumption / capture overrun is EPIPE (XRUN), write
     auto-starts at start_threshold, and ALSA core frees first — a
     repeat HW_PARAMS without HW_FREE must release the old ring/TX/RX
     pages before reallocating (the run-588 audit caught exactly this
     leak).
2. **OASIS virtio-snd spec (via the LKML v2 patch series)** — the
   `virtio_snd_pcm_info` (32-byte) stream caps, the control messages
   SET_PARAMS/PREPARE/RELEASE/START/STOP, and the TX/RX virtqueue
   message shapes. What it says must happen: the driver negotiates
   formats/rates/channels as device bitmasks (only ever bit-tested
   against the known FMTS/RATES tables), submits whole periods on the
   TX queue only after the device answers S_OK to SET_PARAMS, and
   posts capture buffers on the RX queue before START.
3. **linux-ref v7.4-rc3** (`~/linux-ref`, EXTRAVERSION = -rc3 verified
   2026-12-12): present, but the port reference is spec-derived, NOT
   diffed against the tree — no `~/linux-ref` existed when the port
   was written and the coordinator forbade cloning it; `check-sources.sh`
   says so instead of diffing.

## Retoma progress (2026-12-12 ~21:37–21:50 -03)

- Rebase onto 03994eb: DONE. Conflicts resolved (no blind whole-file
  takes): `klib/src/lib.rs` (kept both `smp_balance` + `snd_pcm`),
  `kernel/src/user.rs` (kept main's new /dev/ttyS0 arm + branch's snd
  write arm), docs commit (HEAD sections/rows + branch run-588
  section/row). `grep -c '^<<<<<<<'` = 0 on all files.
- Semantic re-verification post-rebase: lstest.S floor identical to
  main (`cmp $105`); sndtest in USER_ELFS + mkinitrd; user.rs snd
  arms intact (10 refs, MAJOR 116); sndtest uses dynamic open() fds
  (no hard-coded fds).
- Ledger regenerated: `python3 tools/cve-ledger.py` → **844 unique CVEs**
  (842 on main + run-588's 2 new). README still says 842 in two rows —
  update to 844 in the docs-update commit.
- Port gate RE-RUN post-rebase: `ports/virtio-snd/verify-all.sh` —
  C selftest pass, record 452 cases (0 threw), diff **452/452 exact**,
  gate passed.
- Toolchain: qemu-system-x86/mtools/ovmf VERIFIED present 2026-12-12 ~21:52
  -03 by coordinator reinstall (no apt run by this rung):
  /usr/bin/qemu-system-x86_64 (QEMU 8.2.2), /usr/bin/mformat,
  /usr/share/ovmf/OVMF.fd (4 MiB). RAM 5467 MB available.
- VM RESTART ~23:05–02:05 -03 wiped the toolchain again (qemu/mformat/
  OVMF all gone) and SIGTERM'd the first lock-acquire (81 min, never
  acquired). Reinstalled 2026-12-13 ~02:08 -03 via apt (attempt 2,
  after another agent's apt-get pid 6441 released the dpkg lock);
  all three present again. RAM at reinstall: 1492 MB avail (below
  1.5 GB gate threshold); MEMORY-JANITOR cycle 02:0x got OOM-killed
  at 1536 MB held (guarded, oom_score_adj=1000 — died as designed)
  but dropped host cache 1915→591 MB, MemAvailable 2951→2042 MB.
  Lock re-acquire (7200 s) re-started ~02:10 -03 (session
  proc_a31367d2c4a6). Slots at that time: run-613 + perf-sampling.
- Build lock: BOTH slots taken (bitmap-alloc, perf-sampling); acquire
  `virtio-snd` with 7200 s timeout running in background since ~21:50.
  RAM 2958 MB available at last check (other lots' QEMU sessions hold
  ~1.8 GB).

## Retoma 2026-12-13 ~01:14 -03 (resume agent, prev. agent died on infra model error ~01:13)

- Starting state verified: HEAD 5f33e8d7, branch rung/virtio-snd, 6 commits
  on upstream/main 03994eb (merge-base == upstream/main == 03994eb).
  `~/linux-ref` EXTRAVERSION = -rc3 verified. RAM 5281 MB available.
- Toolchain wiped AGAIN by a VM restart (qemu/mformat/OVMF all gone);
  reinstall via apt started ~01:16 -03 (dpkg lock free — fuser empty).
- Build lock: BOTH slots taken — slot 1 run-613, slot 2 run-610 (live).
  Fresh acquire (3600 s) to start once toolchain is back.
- Acquire attempt 1 (~04:20–05:20 UTC): TIMEOUT, no slot. Slots churned
  to other waiters in the mkdir race (run-613 -> run-612 -> ahci-
  conformance on slot 1; run-610 -> migration-hardening on slot 2);
  RAM was never the blocker at timeout (3772 MB, 2 permisos ocupados).
  Attempt 2 (3600 s) started ~05:21 UTC, session proc_b15a825640f6.
- Ledger diff verified correct: only header line 842 -> 844; both new
  CVEs (CVE-2026-64490, CVE-2026-98116) present in the ledger.

## Kernel gate 1 — 2026-12-13 ~06:15 UTC (slot 2, attempt 2 acquired)

- Acquire attempt 2 WON slot 2 ~05:39 UTC (RAM 3647 MB after janitor;
  the janitor itself was OOM-killed at 3072 MB held — guarded, died
  as designed — but the cache drop opened the window). Attempt 1
  (~04:20–05:20 UTC) timed out; slots churned run-613 -> run-612 ->
  ahci-conformance (slot 1) and run-610 -> migration-hardening
  (slot 2) — the acquire is a mkdir race, no FIFO queue.
- VM restart ~05:44 UTC SIGTERM'd the first `make build` mid-way
  (linktest.elf); toolchain wiped again (qemu/mformat/OVMF gone).
  Reinstalled via another lot's apt update (pid 840, ~15 min) +
  install; the dpkg lock was held by pid 19094 when I tried, so I
  waited — the other lot's install already provided the binaries.
- Base re-verified before gating: upstream/main still 03994eb.
- `cargo test -p klib`: **354/354 passed** (10/10 snd_pcm).
- `make build`: exit 0 (kernel.efi in esp.img). NOTE: the build
  regenerates kernel/src/{ext3,ext4,gpt,virtio}_test.img (same
  sizes, different bytes) — build artifacts, left UNCOMMITTED.
- Gate 1 `make run` (RUN_TIMEOUT=1500, TCG): **boot PASS (qemu
  exit 33), 161 tasks, BUT sndtest exit(9) — 9 failures — and
  frames 171804 -> 171802 (LEAK, slab 2), vf 50->58.** Root causes
  found live (the kernel side had never compiled before this gate):
  1. **Positive-errno bug (6 of the 9):** klib snd_pcm errno
     constants are POSITIVE numbers (EINVAL 22, EBADFD 77 — the
     comment claiming "negative i32 returns" was wrong; the C
     reference returns -22/-77 and port.rs negates with
     `-(e as i64)`). The kernel boundary passed them through
     un-negated (`(e as i64) as u64`), so failing ioctls
     "succeeded" returning 22/77. Fix: negate at all 8 kernel
     boundary sites (user.rs conv + HW_REFINE/HW_PARAMS/
     SW_PARAMS/REWIND/FORWARD arms; sound.rs pcm_write/pcm_read
     `Err(e)` arms) — the same idiom the rest of user.rs already
     uses — and correct the klib comment (vendored port copy
     synced, check-sources passes).
  2. **STATUS/DELAY arg order (2 of the 9):** the arms validated
     the arg window before the stream state, so STATUS/START with
     a NULL arg on a freed/unopened stream answered EFAULT
     instead of EBADFD. Fix: state first (pcm_status/pcm_delay),
     arg validation only when there is a status to copy.
  3. **sndtest use-after-close (2 of the 9):** the test closed
     `ctl` at line 202 but used it for the PCM_INFO avail checks
     (0 while open / 1 after close). Fix: close(ctl) moved to
     after its last use.
  (1)+(2)+(3) = 9 failures; each maps to exactly one check.
- Residual base FAILs in gate 1 (flakes, not rung code): dpkgtest
  6, baltest exit(2), iotest epoll_wait, tuntest TUNSETIFF,
  pidfdtest blocked poll, ft2test SA_RESTART futex_waitv,
  pgtest ppoll EINTR. exit(1) tasks: tuntest, bin/dash, busybox
  x2, iotest, pidfdtest, ft2test, bin/bash, pgtest x2; exit(2):
  exectest, sigfault, baltest.
- Frame leak 2 (slab 2) + vf +8 in gate 1: UNDER INVESTIGATION —
  re-gate after the 9 fixes and see if it reproduces; if it does,
  bisect (candidate: failing-test fallout vs snd engine).

## Kernel gate 2 — GREEN 2026-12-13 ~06:39 UTC (slot 2, RUN_TIMEOUT=1500, TCG)

- `cargo test -p klib`: **354/354 passed** (snd_pcm 10/10).
- `cargo clippy --target x86_64-unknown-uefi -p kernel -p klib`:
  exit 0, 0 errors, **0 warnings on touched lines** (211 total,
  all pre-existing on untouched lines; verified by hunk-range
  script against the gate-2 clippy log).
- `make build`: exit 0.
- `make run`: **PASS (qemu exit 33), 161 tasks, frames 171804 ->
  171804 zero leak, sndtest exit(0) — all checks passed.**
  Port gate re-run: 452/452 exact, gate passed.
- Gate-1 2-frame leak + vf +8 did NOT reproduce — flake fallout
  of the failing run, not an snd leak.
- Residual base FAILs (flakes, none in rung code): dpkgtest 6,
  pgtest 3 (stop/cont nanosleep, cont+pending-handler poll EINTR,
  SIGSTOP/SIGCONT replays read), thrtest 1 (group waiter survives
  sibling's setpgid), ft2test 1 (SA_RESTART futex_waitv),
  baltest 1 (at least 2 children ran on >=2 cpus — the other
  baltest FAIL from gate 1 passed this time); exit(1): dpkg-split,
  thrtest, dpkg, bin/dash, pgtest x2, widtest, busybox x2,
  baltest, bin/bash, ft2test; exit(2): exectest, sigfault,
  dpkg-deb. Flips vs gate 1 (iotest/tuntest/pidfdtest now pass;
  thrtest/pgtest/widtest now fail) support the flake reading.
  nettest skipped cleanly on slirp DNS unreachable (no stall).
- Docs-update commit next (HANDOVER gate numbers + cve-matrix row
  + README 842->844 already edited), then bundle + PR draft.

## Kernel gate (PENDING — waiting on build lock + apt install)

- `cargo test -p klib` (count TBD), clippy UEFI on touched lines,
  `make build`, `make run` → must print `boot test: PASS (qemu exit 33)`,
  per-task pid exit lines, frames X -> X zero leak, sndtest exit(0).
- Known base stall: nettest recvfrom without timeout after failed DNS
  poll — if make run hangs there, it is the base bug (run-603 fixed
  the test-side guard on main, but slirp DNS still never replies in
  this cell), not own-code failure; report as such.
- Residual base FAILs to document (flakes, maintainer criterion):
  TBD from the gate log.

## Remaining steps

1. apt install qemu-system-x86 mtools ovmf (retry once lock frees).
2. MEMORY-JANITOR pressure cycles immediately before the gate, then
   klib/clippy/build/make run under the lock.
3. Docs-update commit: HANDOVER section + cve-matrix row updated with
   gate numbers, README 842 → 844 (two rows), ledger already regenerated.
4. Bundle `~/workspace/rustux-push/virtio-snd.bundle` (base..HEAD) after
   fork/main == origin/main verified; PR draft
   `~/workspace/rustux-team/virtio-snd-pr-draft.md`.
5. Report to coordinator: rung, bundle path, HEAD SHA, draft path,
   gate numbers.

## Untracked (do NOT commit)

- `ports/virtio-snd/rust/audit.jsonl` — covered by the port .gitignore.
