# RUN-615 NOTES — rung 43 virtio-mmio conformance (run-615)

## Doc source read (hard rule)
- Document: VIRTIO specification 1.x, section 4.2 "Virtio Over MMIO"
  (+ §3.1 device initialization, §5.2 virtio-blk config), as captured in
  `ports/virtio-mmio/SPEC.md` (written from the spec text + QEMU
  virtio-acpi.c LNRO0005 behavior). No Linux source tree was used for the
  original port (`~/linux-ref` did not exist on that machine); the
  re-verification in this retoma runs against `~/linux-ref` v7.4-rc3
  (EXTRAVERSION = -rc3, verified) via `check-sources.sh` where applicable.
- What the spec says must happen:
  - Registers are 32-bit LE, 32-bit aligned; driver uses only 32-bit
    aligned accesses, never touches unlisted offsets, never writes RO
    regs, never reads WO regs.
  - MagicValue 0x74726976 ("virt") @0x000, Version 0x2 @0x004 (1 = legacy),
    DeviceID @0x008 (2 = block), VendorID 0x1af4 @0x00c.
  - Init sequence (§3.1): reset (Status=0) → ACKNOWLEDGE → DRIVER →
    read features both pages, write accepted subset (MUST include
    VIRTIO_F_VERSION_1 bit 32) → FEATURES_OK + readback (device may
    refuse) → queues (QueueSel/QueueNum/Desc/Driver/Device addrs,
    QueueReady=1) + config read → DRIVER_OK.
  - Status bits: ACK=1, DRIVER=2, DRIVER_OK=4, FEATURES_OK=8,
    NEEDS_RESET=0x40 (device-set), FAILED=0x80.
  - QueueReady only when 1 <= QueueNum <= QueueNumMax, power of two,
    ring addrs nonzero; ConfigGeneration double-read for atomicity.
  - virtio-blk config: capacity u64 @+0 (read-only), request header
    type/ioprio/sector (16 B), status byte; types IN=0, OUT=1, FLUSH=4.
  - Discovery: x86 q35 has no virtio-mmio bus; microvm/ARM expose it via
    ACPI _HID "LNRO0005" + _CRS Memory32Fixed + Interrupt.
- Scope limit (documented): legacy Version 1 layout NOT implemented;
  probe refuses version != 2.

## Base / rebase
- Original commit 6f61c92c on old base 021d3d5f (1 commit, 38 files).
- Rebased 2026-12-12 onto upstream/main 03994eb (verified live via
  `git fetch upstream` + `git rev-parse upstream/main` = 03994ebb).
  New HEAD after rebase + target cleanup: 9c644877.
- Conflicts: only Makefile (2 single-line hunks: USER_ELFS + mkinitrd
  pair list). Resolved by taking main's lines and inserting the rung's
  additions after migtest (vmmtest.elf / vmmtest.elf vmmtest). Zero
  `<<<<<<<` markers after resolution (grep -c = 0 on all touched files).
- Semantic re-verification post-rebase:
  - lstest.S floor: main already at 105; vmmtest adds 1 archive member
    → floor 105 -> 106 (comment updated to "106 root records"); the
    check is `>=`, so the floor is a lower bound.
  - user.rs untouched by this rung (not in diff vs 03994eb); no fd
    numbering changes; main.rs mmio_init hook + virtio.rs new_mmio /
    install_disk / notify_w32 / alloc_ring intact after auto-merge.
  - vmmtest.c: opens /dev/vdb via open() (lowest free fd, no hard-coded
    fd), model-disk conformance checks only.
- Target-artifact cleanup: the rung's own 20 files under
  ports/virtio-mmio/rust/wrappers-rs/target/ removed from the tree
  (git rm --cached + amend) + .gitignore (target/, .rust-anything/)
  added in ports/virtio-mmio/rust/wrappers-rs/. Diff vs 03994eb now
  19 files, +3764/-13, zero virtio-mmio target/ paths.
  - DEVIATION (flagged to coordinator): `git ls-tree -r HEAD | grep -c
    target/` = 3493, NOT zero — all 3493 are tracked in upstream main
    03994eb itself (build artifacts of older ports, e.g.
    ports/lib-argv-split 101, ports/lib-inflate 175, ...). Deleting them
    would be a 3493-file unrelated deletion in this driver PR. The
    rung's own artifacts are gone; the remaining ones belong to main.
    The task's "3513 under lib-argv-split" premise was wrong: only 101
    are under lib-argv-split and 20 were this rung's (virtio-mmio).

## Port re-verification (post-rebase)
- verify-all.sh PASSED 2026-12-12 on 03994eb: check-sources "spec anchors
  intact"; C selftest all invariant groups PASS (13/13);
  rust-anything record 154 cases (0 threw); diff 154/154 exact;
  gate PASSED; cargo test --release 7/7 (probe_and_handshake,
  handshake_refused_without_version_1, irq_set_and_ack,
  config_generation_and_churn, queue_setup_valid_and_invalid,
  reset_clears_ready_and_irq, +1).
- Corpus committed: cases.jsonl + recorded-from.json (tracked in sibling
  ports too). audit.jsonl left untracked (precedent). rust-anything.json
  reformatting churn from the script reverted (content identical).

## Kernel gate (needs build lock)
- BLOCKED on the build lock — 3 acquire attempts × 3600 s all timed out, 0 s of gate run. No slot was ever held by run-615; nothing was expropriated or bypassed.
  - Attempt 1: ~02:07–03:07 -03, `build-lock: timeout sin slot (RAM 3737 MB, 2 permisos ocupados)`. Slots held the whole hour by run-613 → cve-ledger-validation (slot 1, from 02:08) and perf-sampling → seq-buf (slot 2, from 02:06).
  - Attempt 2: ~03:09–04:09 -03, `build-lock: timeout sin slot (RAM 4352 MB, 2 permisos ocupados)`. Slot 1 cve-ledger-validation held 02:08–~04:02 (~1h55m) then run-613 took it; slot 2 seq-buf → run-611 (~03:24) → rbtree (~03:50). Every turnover went to another waiter (run-611, rbtree, run-613) — the acquire loop has no fairness queue, it is a 15 s poll race.
  - Attempt 3: started ~04:10, killed ~04:12 by a runtime restart (session proc_d2f89013fdec lost, no slot held — verified: no run-615 acquire process, slots run-613/run-610); restarted ~04:12–05:13 -03, `build-lock: timeout sin slot (RAM 5582 MB, 2 permisos ocupados)`. Slot 1 run-613 → run-612 (~04:38) → ahci-conformance (~05:03); slot 2 run-610 → migration-hardening (~05:07).
  - Other waiters seen queued during the window: migration-hardening (7200 s), ahci-conformance, perf-sampling (7200 s). At stop time (05:13 -03) slots are ahci-conformance + migration-hardening.
  - What WAS done while queued: docs commit d4fbf3ba (HANDOVER section, cve-matrix row, ledger 842→848, README Dec 12 row); env verified (linux-ref EXTRAVERSION=-rc3, rust-anything 5.2.0, qemu-system-x86_64 + mformat/mcopy + /usr/share/ovmf/OVMF.fd present after the coordinator's apt install finished); base confirmed still upstream/main 03994eb at stop time; diff vs base still 24 files +3946/-13, zero target/ paths in the rung diff and in ports/virtio-mmio.
  - HANDOVER.md and README.md still carry `[GATE: ...]` placeholders to fill once the kernel gate runs; cve-matrix row likewise. No bundle, no PR draft — both require a green gate first.
  - Resume: re-acquire the lock (a fresh 3600 s attempt), run MEMORY-JANITOR cycles immediately before the gate, then klib → clippy → make build → make run, fill the [GATE] placeholders, commit, bundle, draft.

## Kernel gate — second resume agent (2026-12-13 ~02:15–04:31 -03): 3 more attempts, 0 s of gate run
- Total for the rung now: 6 acquire attempts, 0 s of kernel gate, no slot EVER held by run-615. Nothing expropriated or bypassed; the acquire loop is a 15 s poll race with no FIFO queue — every turnover in this window went to another waiter.
  - Attempt 4 (this agent, #1): ~05:15–05:44 UTC, killed ~05:44 UTC by a runtime restart (session proc_7934ea96d4d2 lost after ~29 min; exec-log empty, no slot held — verified: slots ahci-conformance + virtio-snd, no run-615 acquire process). Slots at start: ahci-conformance + migration-hardening. One turnover seen: slot 2 migration-hardening → virtio-snd (~05:37–05:39 UTC). RAM swung 5685 → 1183 MB during the attempt.
  - Attempt 5 (this agent, #2): ~05:44–06:44 UTC, full 3600 s timeout, `build-lock: timeout sin slot (RAM 3800 MB, 2 permisos ocupados)`, ACQUIRE_EXIT=1. Zero turnovers until the final minutes: slot 2 virtio-snd → memfd-mseal (~06:38–06:41 UTC) — another waiter won it. ahci-conformance held slot 1 the entire hour (since 05:00 UTC, 1h44m+ by attempt end). RAM swung 5373 → 737 MB → 5057 MB.
  - Attempt 6 (this agent, #3): ~06:45–07:31 UTC, killed ~07:31 UTC by a second runtime restart (session proc_31d9402e0a2d lost after ~46 min; exec-log empty, no slot held — verified: slots ptrace-opts + run-609, no run-615 acquire process). Turnovers, all to other waiters: slot 1 ahci-conformance → run-606 at 07:00:29 UTC (ahci hit the script's 2 h stale mark; the script's own stale-cleanup freed it, run-606 won the race), slot 2 memfd-mseal → run-609 (~07:01–07:05 UTC), slot 1 run-606 → ptrace-opts (~07:21–07:25 UTC). RAM swung 5666 → 833 MB → 3551 MB.
  - 3-attempt budget for this turn exhausted per the task instruction (attempts 4–6); stopping here, NOT starting a 4th acquire. At stop time (07:31 UTC / 04:31 -03): slots ptrace-opts + run-609, RAM 537 MB, base still upstream/main 03994eb (verified live), HEAD d4fbf3ba unchanged, tree clean except untracked RUN-615-NOTES.md + audit.jsonl (do not commit the latter).
  - Still pending, unchanged: kernel gate (klib, clippy, build, make run), [GATE] placeholders in HANDOVER.md / README.md / cve-matrix row, bundle, PR draft.
  - Resume (next agent): re-acquire the lock, run MEMORY-JANITOR cycles immediately before the gate, then klib → clippy → make build → make run, fill the [GATE] placeholders, commit, bundle, draft. Note: two runtime restarts in one turn killed two acquires mid-wait — if restarts keep recurring, consider asking the coordinator for a longer-lived or differently-scheduled slot, or for the lock protocol to gain a FIFO queue (the 15 s poll race is what keeps run-615 losing every turnover: 10+ turnovers observed across 6 attempts, 0 won).

## Kernel gate — third resume agent (2026-12-13 ~07:33–11:20 UTC / 04:33–08:20 -03): SLOT WON, GATE VERDE
- Total for the rung now: 8 acquire attempts, slot held once (this turn), kernel gate run twice. Full numbers in `docs/virtio-mmio/gate.log`.
  - Attempt 7 (this agent, #1): ~07:35–08:34 UTC, full 3600 s timeout, `build-lock: timeout sin slot (RAM 5045 MB, 2 permisos ocupados)`, ACQUIRE_EXIT=1. Turnovers, all to other waiters: slot 2 run-609 → run-606 (~07:42, won right after a janitor cycle reopened the window to 6583 MB), slot 1 ptrace-opts → run-611 (~08:01), slot 1 run-611 → e1000-conformance (~08:22). RAM swung 4302 → 1266 MB (3 janitor cycles run).
  - Attempt 8 (this agent, #2): ~08:34–09:31 UTC, KILLED by a runtime restart at ~09:31 UTC (session proc_bb2ea053d928 lost after ~56 min; exec-log empty, no slot held — verified: slots ahci-conformance + run-610, no run-615 acquire process). Does NOT count per the coordinator rule. Turnovers in its window: slot 1 e1000-conformance → ahci-conformance (~09:03), slot 2 run-609 → run-610 (~09:16). Janitor OOM-killed once during a cycle (host pressure) but the window still opened to 6355 MB.
  - Attempt 8-relaunch (same attempt number, restart does not count): ~09:32–09:58 UTC, WON slot 1 at 09:58 UTC (`build-lock: slot 1 adquirido por virtio-mmio (RAM 2235 MB)`). Turnover just before the win: slot 2 run-610 → run-591 (~09:51); slot 1 freed by ahci-conformance (held since 09:02) and this acquire won the race for the first time in the rung's history.
  - Lock history for the rung: 8 attempts, 2 timeouts counted this turn (7) + 1 restart-killed (8, relaunched), 0 slots in attempts 1–6, first slot ever held in attempt 8-relaunch.
- Gate fixes found by the kernel gate (the port gate never compiled the kernel — first kernel compile of this rung):
  - 8b93c470: `virtio::Vq` was private while `alloc_ring`/`new_mmio` are pub(crate) and virtio_mmio.rs calls them (E0603 x4); `model_alloc`: p (u64) + k (usize) (E0308+E0277). No behavior change.
  - b91922fb: 4 clippy style lints in virtio_mmio.rs (manual_range_contains x2, question_mark, unnecessary_map_or). Touched files now 0 warnings.
  - 82c78158: blktest "open vdb -> ENXIO" FAILed in run 1 because the model disk registers as disk 1 = /dev/vdb (intended topology change, not a kernel bug). ENXIO probe retargeted to vdc (254:32); vdb open asserted. Verified exit(0) in run 2.
  - Clippy ordering note: the 3 missing-include_bytes errors (vdso.so, hello.elf, ext2_test.img) are build artifacts generated by `make build`; clippy must run after a build, not before. Regenerated tracked test images (ext3/ext4/gpt/virtio_test.img) reverted with `git checkout --` after each build so the diff stays clean.
- Gate numbers (TCG, RUN_TIMEOUT=1500, slot 1):
  - klib: 344/344. clippy UEFI: exit 0, 0 errors, 0 warnings in touched files (98 pre-existing elsewhere). make build: exit 0.
  - make run 1 (10:20–10:45 UTC, FULL): PASS exit 33, 162 tasks, frames 171780 -> 171780 zero leak; selftest 39/39; vmmtest 17/17 ok exit(0); lstest exit(0), floor 106 held; blktest exit(1) — the stale vdb expectation only.
  - make run 2 (10:48–11:19 UTC, FINAL TREE): blktest exit(0), vmmtest exit(0), lstest exit(0), selftest 39/39; killed by the 1500 s timeout at guest 151 s (qemu exit 124) while progressing normally — no stall, no hang; host load avg 7.14 on 4 CPUs. No run 3: kernel unchanged since run 1's full PASS (only blktest.c changed after run 1); a third run under the same load would most likely hit the same wall.
  - Residual FAILs: run 1 15 lines + run 2 (partial) 10 lines, all in documented flaky families outside the rung's code — dpkgtest x6 (dpkg SIGSEGV, parked flake, same 6 lines as xhci gate 3), baltest spread x2 (parked flake), pgtest/thrtest setpgid + stop/cont + cont+pending-handler (timing family), tuntest (timing), iotest poll/epoll (run 2 only), aptest statfs RAMFS (run 1 only; mnttest passes the same class with 0 failures). The FAIL set differs between the two runs — supports the flake hypothesis.
- [GATE] placeholders filled in HANDOVER.md, README.md, cve-matrix row (this resume). Gate log: `docs/virtio-mmio/gate.log` (trimmed summary; raw serial dumps discarded per tcp-ipv6 precedent).
- Slot 1 released after the gate (this resume).

## Bundle / PR draft
- Bundle: `~/workspace/rustux-push/virtio-mmio.bundle` (03994eb..HEAD,
  verified with `git bundle verify`). PR draft:
  `~/workspace/rustux-team/virtio-mmio-pr-draft.md` (English, xhci
  format), citing the bundle HEAD. No push, no PR opened by this
  resume — the push agent does that.
- Final tree: HEAD = this commit (docs commit 8c3c747e + this notes
  update). Diff vs 03994eb: 24 files + gate fixes (see `git diff
  --stat 03994eb..HEAD`); zero target/ paths in the rung diff.
  Untracked and NEVER committed: ports/virtio-mmio/rust/audit.jsonl.
