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
- Ledger diff verified correct: only header line 842 -> 844; both new
  CVEs (CVE-2026-64490, CVE-2026-98116) present in the ledger.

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
