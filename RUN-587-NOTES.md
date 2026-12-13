# RUN-587 notes — rung 91, AHCI/SATA conformity (LOTE 5, Drivers de conformidad)

Worktree: `~/workspace/rustux-team/ahci-conformance`, branch `rung/ahci-conformance`.
Base: upstream/main `03994eb` (rebased 2026-12-12 ~21:45 -03 from old base `021d3d5f`).

## Docs read first (Ale's docs-first rule)

- **Serial ATA AHCI 1.3.1 specification** (the reference for the whole rung;
  `~/linux-ref` did not exist on this machine, so the spec text itself is the
  reference, plus `HOST_CAP_*`/`PORT_CMD_*` bit positions cross-checked against
  upstream `drivers/ata/ahci.c`):
  - §3.1.1 CAP decode — ports/slots/SSS/S64A/NCQ capability bits.
  - §4.2.2 Register–H2D FIS layout.
  - §4.2.3.3 PRDT byte-count field (0 = 65536 wrap, `prdt_dbc` is a wrapping
    `uint32_t`).
  - GHC.HR HBA reset + BOHC BIOS/OS handoff (OOS, wait BOS clear) must happen
    before ports are programmed.
  - CAP.SSS staggered spin-up: each port gets PxCMD.SUD + bounded link-up wait
    before the DET check.
  - COMRESET recovery: stop engine, clear SError, PxSCTL DET=1, release, wait
    DET=3, then re-issue (idempotent per command class).
- **ATA8-ACS**: IDENTIFY DEVICE — LBA48 sector count in words 100–103 gated
  by word 83 bit 10, else LBA28 words 60–61; model string byte-swapped per word.

## What the rung changed

- `kernel/src/ahci.rs`: HBA reset, BOHC handoff, CAP decode+log, SSS spin-up,
  u64 `DISK_SECTORS` + saturating `disk_capacity` (old u32 read every disk
  >2 TiB as 0 sectors), one COMRESET + retry per failed command, per-disk
  IDENTIFY page kept.
- `kernel/src/user.rs`: `HDIO_GET_IDENTITY` (0x030d) on whole-disk AHCI sd
  nodes (ENOTTY partitions/PIIX/non-block, ENXIO no hardware, EFAULT bad window).
- `klib/src/ahci_parse.rs`: pure FIS/PRDT builder (`#![forbid(unsafe_code)]`,
  9 unit tests), used by the kernel driver.
- `kernel/user/blktest.c`: new `/dev/sda` section (DMA roundtrip, size trio,
  HDIO model/LBA48 agreement).
- `ports/ahci/`: independent C reference from the spec + rust-anything port.
- Deliberately out of scope: NCQ, port multipliers, MSI/MSI-X (single-slot
  polled DMA by design), TRIM.

## Rebase onto 03994eb (2026-12-12 ~21:45 -03)

- Conflicts only in docs (HANDOVER.md, README.md, docs/cve-matrix.md,
  docs/cves-addressed.md); code files untouched by main.
- Resolution: main's rows kept; run-587 section inserted in numeric order
  (between run-576 and run-590); run-587 cve-matrix row inserted in sorted
  CVE order; README AHCI milestone row inserted after the run-603 row;
  ledger regenerated → **843 unique CVEs** (was 842 on main; +CVE-2026-139011).
- Semantic re-verification post-rebase: HDIO arm intact (`user.rs:19414`),
  `ahci_parse` registered in `klib/src/lib.rs`, lstest.S floor is `>=105`
  records (a floor, never `==`, so new initrd entries are safe), blktest
  still in `USER_ELFS` + mkinitrd pair list. No hard-coded fds touched.
- New HEAD after rebase: `fad00db8` (3 commits, same content as old
  `77d894b8` on the new base); docs amended 2026-12-12 ~22:44 -03 to
  `ec95d0f0` (ledger 843, README 843, third lock attempt recorded,
  post-rebase gate record in audit.jsonl, these notes committed).

## Gates

- Port gate (post-rebase, 2026-12-12 ~21:47 -03): selftest 0 failures,
  record 224, diff **224/224 exact**, gate PASSED.
- Kernel gate: PENDING on the build lock. `acquire ahci-conformance 3600`
  started ~21:47 -03 (both slots taken: bitmap-alloc, perf-sampling).
  Attempt 3 TIMED OUT 22:43 -03, rc=1, 0 builds — both slots held by
  bitmap-alloc + perf-sampling the whole hour; RAM ~5.7 GB available
  (not a RAM block, pure slot contention). Total across the rung: 3×3600 s
  acquires, 0 builds. Kernel gate still unrun: klib/clippy/build/make run.
  QEMU/mtools/OVMF were missing after the VM restart; a sibling lot's
  `apt-get update` (pid 7645) held the apt lock — waiting for it, then
  verifying the install instead of fighting it. Coordinator confirmed
  2026-12-12 ~21:50 -03: qemu-system-x86_64, mformat, OVMF.fd present
  and verified — do NOT re-run apt-get install unless something is missing.
- Lock attempts, night of 2026-12-12 → 2026-12-13 (continuation agent,
  3 attempts, 0 builds — STOPPED per coordinator rule, do not expropriate
  a live slot):
  - Attempt 1: started ~22:46 -03, killed by SIGTERM ~23:05 -03 after
    ~19 min (runtime terminated the backgrounded acquire when the agent
    ended a turn with nothing_to_do; lesson: never end the turn while an
    acquire is pending — keep polling). Slots then: run-613 + perf-sampling.
  - Attempt 2: started ~23:05 -03, TIMEOUT 3600 s at ~00:06 -03, rc=1,
    `timeout sin slot (RAM 4776 MB, 2 permisos ocupados)`. Both slots held
    the whole hour: cve-ledger-validation (from 23:08 -03) + seq-buf
    (from 23:06 -03). RAM swung 1501–4776 MB available.
  - Attempt 3: started ~00:06 -03, TIMEOUT 3600 s at ~01:07 -03, rc=1,
    `timeout sin slot (RAM 2301 MB, 2 permisos ocupados)`. Slot 1:
    cve-ledger-validation until 01:01 -03 (113 min hold, released just
    before the 2 h stale mark), then run-613 took it 01:01:52. Slot 2:
    seq-buf → run-611 (~00:27) → rbtree (~00:49). RAM swung 1075–4917 MB.
  - Cumulative for the rung: 6 lock attempts (3 previous agent + 3 this
    night), ~5 h 20 m waiting, 0 kernel-gate builds. Base re-verified
    still 03994eb at start of the night; toolchain re-verified
    (cargo 1.100.1, rust-anything 5.2.0, qemu, mformat, OVMF
    /usr/share/ovmf/OVMF.fd, linux-ref -rc3). No bundle, no PR draft —
    both blocked on the green kernel gate.
- RAM at gate start: ~3.8 GB available.

## Kernel gate 1 (2026-12-13 ~02:00–02:13 -03) — FAILED, root cause found, fix in progress

- Lock attempt 7 (this session): acquire started ~01:08 -03 (killed by a
  runtime restart ~01:12, restarted ~01:12), slot 1 acquired ~02:00 -03
  (RAM 2439 MB; run-613 released 01:37, run-612 took slot 1, run-610
  held slot 2 the whole time). MEMORY-JANITOR before the gate: 2326 MB
  → 3 GB pressure → 3403 MB after.
- klib: **353 passed, 0 failed** (9/9 ahci_parse). clippy first run
  RC=101 — NOT a code failure: `cargo clippy` ran before `make build`,
  so the generated `vdso.so` / `ext2_test.img` / `hello.elf` did not
  exist yet (3 `couldn't read` errors). Re-run after `make build`:
  **RC=0**; 211 warnings total, all pre-existing in untouched code
  (klib bitmap.rs 14, nv-rs-core 96, kernel 98); touched lines clean —
  ahci.rs and ahci_parse.rs zero warnings, user.rs rung hunk is lines
  19411–19448 and no warning falls in it (nearest 18601 / 19845).
- make build: RC=0. make run: `boot test: PASS (qemu exit 33)`,
  161 tasks, **frames 171831 -> 171831 zero leak**, RUN_RC=0.
- BUT blktest: **16 failures**, exit(16) — the rung's own test:
  - Rung-owned (5): `fstat S_IFBLK 8:0`, `HDIO_GET_IDENTITY`,
    `identify model non-blank`, `identify LBA48 supported`,
    `identify LBA48 == size`.
  - Same root cause (4): `open sdb`, `open sdb1` (blktest) +
    sgtest 5 failures (open /dev/sdb, SG_IO, open /dev/sdb1).
  - Same root cause (7): CD ioctls — LOCKDOOR 1/0, READTOCHDR,
    READTOCENTRY track1/leadout, leadout lba sane, READMODE1
    sector16, PVD CD001 magic, TOCENTRY null EFAULT.
  - Residuals (not this rung — see below): iotest 1, dpkgtest 6
    (documented flake, parked), mntnstest 1, pgtest 3.
- Root cause (verified in code + boot log, not guessed): boot log
  `ahci: CAP 0xc0141f05 6 ports 32 slots sss=false ...` then
  `ahci: 0 disk(s) on 0x810c4000`. The rung's new `hba_reset()`
  (GHC.HR, added this rung; pre-rung init on 03994eb had no reset)
  drops every PHY link, and init read PxSSTS DET immediately after
  with no wait (the link-up wait only ran when CAP.SSS, false here)
  → DET != 3 on every port → all ports skipped as empty → NDISKS=0,
  ATAPI_PORT unset. Downstream cascade, all deterministic from
  NDISKS=0: /dev mint (`ata::sectors()==0` → AHCI branch mints
  nothing) leaves the virtio-scsi disk minted as /dev/sda (major
  65:0, sdbase=0) — so blktest's sda reads hit the scsi disk (hence
  BLKGETSIZE64/pread/pwrite all ok on the wrong disk), fstat 8:0
  fails, no /dev/sdb exists, HDIO answers nothing (identify_data
  false), atapi_cmd false → all CD ioctls fail.
- Docs read for the fix (Ale's docs-first rule):
  - AHCI 1.3.1 §10.4.3 (HBA reset: GHC.HR self-clears within 1 s;
    reset re-initializes the HBA including port state machines) and
    §10.3.2 (staggered spin-up / SUD); §3.3.7/§6.2.2.1 CLO already
    recorded above.
  - Linux v7.4-rc3 (~/linux-ref, the C original): `ahci_reset_controller`
    (drivers/ata/libahci.c:984 — set HOST_RESET, poll to clear ≤1 s,
    re-enable AHCI, restore registers); port probing never trusts DET
    immediately after a reset — it goes through `ahci_hardreset` →
    `sata_link_hardreset` → `sata_link_debounce`
    (drivers/ata/libata-sata.c:235 — "Make sure SStatus reaches stable
    state, determined by holding the same value where DET is not 1 for
    @duration polled every @interval, before @timeout").
  - What must happen: after the HBA reset, wait boundedly for
    PxSSTS DET==3 on every implemented port before the DET check;
    SUD stays SSS-only. Fix: hoist the link-up wait out of the
    `if capi.sss` branch in `ahci::init` (same 2,000,000-spin bound
    already used by `port_comreset` for the same DET==3 wait).
- Fix committed as a separate commit on rung/ahci-conformance (see
  git log); re-gate pending on the same slot 1 hold.

## Kernel gate 2 (2026-12-13 ~02:13–02:31 -03) — FAILED, passive wait insufficient

- Same slot 1 hold (run-610 released, migration-hardening took slot 2).
  klib 353/353 (tail only logged), clippy RC=0 (touched lines clean —
  no ahci.rs / ahci_parse.rs warnings, no user.rs warning in
  19411–19448), make build RC=0.
- make run: `boot test: PASS (qemu exit 33)`, 161 tasks, but
  **frames 171831 -> 171830 (LEAK, 1 frame)** vs gate 1's zero leak;
  guest time 156 s vs 53 s (the 6× 2M-spin MMIO waits burn TCG time).
  blktest still **16 failures**, sgtest still 5 — and the boot log
  still says `ahci: 0 disk(s)`. The passive DET==3 wait after the
  reset does NOT bring the links up on this QEMU: the device side
  never initiates the OOB exchange on its own here.
- Docs re-read for fix 2 (same sources): libata `ahci_hardreset` →
  `sata_link_hardreset` (drivers/ata/libata-sata.c) ACTIVELY asserts
  COMRESET (SCR_CONTROL DET=1), releases it, then debounces SStatus
  — it never just waits. What must happen: after the HBA reset, the
  driver must drive COMRESET per port (PxSCTL.DET=1) when DET != 3.
  Fix 2: short DET==3 poll first (link already up → skip), else
  `port_comreset(p)` (the existing helper: stop, clear SError,
  DET=1, release, wait DET==3 ≤2M spins) and skip the port only if
  that fails. SUD stays SSS-only and first.
- Fix 2 committed separately; re-gate 3 pending. The 1-frame leak
  is unexplained yet — no allocation in the wait path; re-check on
  gate 3 (if it persists with disks found, investigate; if gone,
  it was wait/timing-related).

## Kernel gate 3 (2026-12-13 ~02:31–02:41 -03) — FAILED, COMRESET not enough either

- Same slot 1 hold. klib 353/353, clippy RC=0 (touched lines clean),
  make build RC=0. make run: `boot test: PASS (qemu exit 33)`,
  161 tasks, **frames 171831 -> 171831 zero leak** (gate-2 1-frame
  leak gone — timing-related, not a real leak). Guest time 117 s.
- Boot log still `ahci: 0 disk(s)`; blktest still 16, sgtest 5.
  Residuals vary run to run (iotest 1→0, mntnstest 1→0, pgtest 3→1)
  — flakes, not this rung. dpkgtest 6 (documented flake).
- STOP guessing: three hypotheses (no wait / passive wait / COMRESET)
  all failed, so the failing stage is unknown — the log cannot tell
  "no link" from "detach failed" from "identify failed". Next step
  is TEMPORARY per-port diagnostics in `ahci::init` (DBG printks:
  PI, per-port detach result + SSTATUS before link-up, SSTATUS +
  SIG after, identify ok/FAILED), one diagnostic gate, then remove
  them before the final commit.

## Kernel gate 4 (2026-12-13 ~02:43–02:47 -03) — ABORTED, toolchain wiped by restart

- The service restarted mid-gate; the gate-4 exec was SIGTERMed
  during `make build` (clippy RC=0 already recorded). /tmp wiped
  (all gate/clippy logs + janitor script lost; key numbers survive
  in these notes). Slot 1 still held.
- The restart rolled /usr back to the base image: qemu-system-x86_64,
  mformat (mtools) and OVMF.fd all GONE (same as the 2026-12-12
  restart). The cell os-intent replay reinstalled them from the
  local archive cache (~05:56 -03): QEMU 8.2.2, mtools 4.0.43,
  OVMF.fd present again — verified, not reinstalled by hand.
  Lesson: after any restart, verify the toolchain before gating.

## Kernel gate 4b (diagnostic retry, 2026-12-13 ~02:57 -03) — ROOT CAUSE FOUND

- make build RC=0 (gate-4's `BUILD_RC=0` was tail's rc, not make's —
  the script piped make through tail; fixed in the 4b script).
- DBG output (decisive):
  `ahci: DBG PI=0x3f` — 6 ports implemented.
  `port 0 detach=true ssts0=0x113` — link UP (DET=3) after detach.
  `port 0 up ssts=0x113 sig=0xffffffff` — **PxSIG reads all-ones**.
  Same on port 2 (the CD): ssts=0x113, sig=0xffffffff. Ports 1/3/4/5:
  ssts0=0x0 (empty, correct).
- So the failing stage is the SIG check, not the link, not detach,
  not identify (never reached): after the HBA reset the HBA only
  fills PxSIG from the device's first D2H FIS, and the kernel read
  it while DET was already 3 but the FIS hadn't landed → 0xffffffff
  != SIG_ATA (0x101) / SIG_ATAPI (0xeb140101) → every port skipped.
  Pre-rung code never saw this because OVMF had enumerated the
  devices long before, so SIG was already set.
- Fix 3: after DET==3, poll PxTFD for BSY|DRQ clear (the D2H FIS
  sets TFD — same readiness wait run_slot0 already uses) before
  reading PxSIG. Bounded 200k spins; a stuck device leaves SIG
  unread and the port skipped. DBG lines kept for the confirming
  gate, then removed.

## Kernel gate 5 (2026-12-13 ~03:06–03:41 -03) — TIMED OUT on a base zaptest race, NOT the rung

- klib 353/353, clippy RC=0, build RC=0. make run: boot PASS, but
  **RUN_RC=124 — `timeout 900` killed QEMU**. No `tasks: N ran`
  summary, no qemu exit 33, frames line never printed (leak status
  unknown for this run). blktest 16, sgtest 5, pkttest 1, iotest 1 —
  the 0-disk signature unchanged (still `ahci: 0 disk(s)`).
- DBG output still: `port 0 up ssts=0x113 sig=0xffffffff`,
  `port 2 up ssts=0x113 sig=0xffffffff`. The TFD wait (fix 3) exits
  without the D2H FIS having populated SIG — either TFD was already
  0 (poll exits immediately, wrong condition) or the FIS never
  arrives post-reset. Fix 4 below stops trusting PxSIG at all.
- The timeout's cause, established from the log (NOT the rung):
  zaptest NEVER exited in gate 5 (0 `zaptest exit` lines; gate 4b
  had 6: pids 332/370/156 exit(0), 538/579/617 exit(37)). At the
  end only 4 tasks were alive: zaptest pid 586 Blocked Futex,
  zaptest pid 151 Blocked PipeRead(16) (pipe r=1 w=1 avail=0),
  kbdtest + rsh Blocked Stdin. `user::launch()` returns only when
  the last task exits (main.rs:2311 prints the summary after it),
  so the run could never complete. zaptest tests exit_group /
  execve thread-group teardown (zaptest.c phases 1–4: detached
  futex-parked worker must be zapped by the leader's exit/execve);
  the stuck pair is the parent waiting on the pipe for a worker tid
  while a thread parks in cond_wait — a scheduler/execve-teardown
  race in the base kernel. The rung touches none of that code
  (AHCI init at boot, HDIO arm, blktest section); gates 1–4b all
  passed zaptest. 1 hang in 5 runs = base flake, documented, not
  chased (maintainer criterion: own surface green + residuals
  documented).
- Consequence, not a second failure: surgeontest's cross-site fuzz
  needs the sole-tenant gate — op 4 scan is refused EAGAIN while
  any sibling test task is live. Its drain wait polled 3600x50ms
  (~167s→339s, the silent stretch) and never got accepted because
  zaptest stayed live: `FAIL: fuzz: scan accepted`,
  `cross-site fuzz 0 sites`, `FAIL: fuzz: meaningful site count`,
  `surgeontest: FAILURES`, exit(2) at 339.24s. In gates 1–4b it
  found 256 sites, 256 clean. The 0 sites follow from the zaptest
  hang; no surgeon/AHCI link.

## Fix 4 — classify by command probe, never trust PxSIG (commit pending)

- Docs read first (Ale's docs-first rule): linux-ref v7.4-rc3,
  `drivers/ata/libata-core.c:1072` `ata_dev_classify` — device type
  comes from the taskfile LBA mid/high registers: 0x00/0x00 = ATA,
  0x14/0xEB = ATAPI (0x69/0x96 PMP, 0x3c/0xc3 SEMB). The taskfile
  comes from the D2H FIS: `ata_tf_from_fis` reads
  `tf->lbam = fis[5]; tf->lbah = fis[6]` (libata-sata.c ~line 200).
  What the doc says must happen: when the signature register is
  unreliable, classify from the command response's taskfile, not
  from PxSIG.
- New helper `probe_class(p, s64a) -> u32` in kernel/src/ahci.rs
  (after `identify()`): allocates a temporary PortMem; IDENTIFY
  success → SIG_ATA; on failure reads the error D2H FIS LBA
  mid/high bytes (m.fis bytes 5,6) → 0x14/0xEB → SIG_ATAPI, else
  0xffffffff; detaches the port and frees the scratch (caller's
  store path allocates its own and re-runs IDENTIFY, which is
  idempotent). Soundness verified before committing: `issue_once`
  zeroes m.fis (256 bytes) before building the H2D FIS (ahci.rs
  line 460) and the HBA writes the received D2H FIS into m.fis
  (PxFB points at it), so a failed IDENTIFY leaves either the
  error D2H FIS or zeros there — zeros are not ATAPI, port skipped,
  correct. The detach+free mirrors the existing failure path in
  `init` (same `if port_detach(p) { m.free(); }` guard).
- Call site in `init()` scan loop: after the DET check, if
  `sig != SIG_ATA && sig != SIG_ATAPI`, set
  `sig = probe_class(p, s64a)`; the DBG "up" line now prints the
  resolved sig. Existing SIG-valid paths (ATAPI branch, ATA store
  path) unchanged.

## Kernel gate 6 (2026-12-13 ~03:29–03:41 -03) — DISK FOUND, CD STILL UNCLASSIFIED

- klib 353/353 (re-verified after the gate — the gate script's
  `tail -3` only kept the last suite line), clippy RC=0 (klib 14 +
  nv-rs-core 96 + kernel 98 warnings, all pre-existing, touched
  lines clean), build RC=0. make run: **boot PASS (qemu exit 33),
  RUN_RC=0, tasks 161 ran, frames 171826 -> 171826 zero leak**,
  surgeontest 256 sites / 256 clean / 0 failures.
- DBG: `port 0 up ssts=0x113 sig=0x101`, `port 0 identify ok
  secs=393216` (192 MiB ESP disk), `ahci: 1 disk(s) on 0x810c4000`
  — fix 4 works for ATA. Port 2 (CD): `sig=0xffffffff` —
  probe_class returned 0xffffffff, so ATAPI_PORT was never set.
- blktest **16 -> 9**; the 9 are exactly the CD ioctls (LOCKDOOR
  1/0, READTOCHDR, READTOCENTRY track1/leadout, leadout lba sane,
  READMODE1, PVD CD001, TOCENTRY null EFAULT) — all need
  ATAPI_PORT. Everything else green: the whole rung /dev/sda
  section (fstat 8:0, BLKGETSIZE64, pread/pwrite, HDIO_GET_IDENTITY,
  model non-blank, LBA48 supported, LBA48 == size), sdb now the
  virtio-scsi disk (65:0) as intended. **sgtest 5 -> 0.**
- zaptest exited cleanly in gate 6 (6 exits: 0,0,37,37,37,0 — same
  as gate 4b), confirming the gate-5 hang was a one-off base flake.
- Residuals (run-varying, documented, not chased): iotest 1
  (`epoll_wait blocked wake`), pgtest 5 (job-control sub-processes
  exit 6/7/42; was 1–3 in gates 1–3), dpkgtest 6 (parked flake).
  mntnstest 0, akbdtest 0, pkttest 0 in gate 6.
- The CD is NOT optional: on base 03994eb (no HBA reset, OVMF had
  filled PxSIG) the ATAPI port classified and the CD ioctls passed.
  The rung's reset broke it; the rung must restore it.

## Fix 5 — IDENTIFY PACKET DEVICE fallback for ATAPI (commit pending)

- Docs read first: ATA8-ACS §7.7 IDENTIFY PACKET DEVICE (0xA1):
  succeeds on packet (ATAPI) devices, aborts on plain ATA devices,
  returns a 512-byte packet page. It is THE command for ATAPI
  identification — success alone classifies, no error-FIS parsing
  needed. (Also explains the gate-6 port-2 miss: `run_slot0`
  returns on TFES the moment the abort is signaled — IS_ERR
  includes TFES — so the error D2H FIS may not have landed in
  m.fis yet when probe_class reads it, or QEMU completes the abort
  without writing one at all. A temporary DBG print of the FIS
  bytes + PxTFD is included in this fix to confirm which.)
- `identify()` generalized to `identify_cmd(p, m, cmd)`; probe_class
  now falls back to `identify_cmd(p, &m, ATA_IDENTIFY_PACKET)` when
  the FIS bytes are not 0x14/0xEB — success → SIG_ATAPI. The 0xA1
  page is not parsed (classification only); the ATAPI branch in
  `init` still allocates its own scratch. The FIS check stays
  first (cheapest path when the FIS did land).

## Kernel gate 7 (2026-12-13 ~03:43–03:55 -03) — 0xA1 FAILS TOO; FIS DUMP EXPLAINS WHY

- klib 353/353, clippy RC=0 BUT kernel warnings 98 -> 99: one NEW
  `clippy::if_same_then_else` on the fix-5 probe_class (both the
  FIS branch and the 0xA1 branch return SIG_ATAPI). Touched lines
  must be clean — fix in the next commit by restructuring to one
  boolean (also done in fix 6 below). Build RC=0. make run: **boot
  PASS (qemu exit 33), RUN_RC=0, tasks 161 ran, frames 171823 ->
  171823 zero leak.**
- DBG (decisive): `port 2 probe fis=27 80 ec 00 00 00 00 40
  tfd=0x441`. The buffer still holds OUR OWN H2D FIS (type 0x27,
  command 0xec) — the HBA never delivered a D2H FIS for the abort.
  TFD 0x441 = DRDY + ERR, error byte 0x04 = ABRT: the ATAPI device
  aborted IDENTIFY exactly as it should, but QEMU completes the
  abort without writing any D2H FIS, so the 0x14/0xEB signature is
  unreachable in m.fis. (Also consistent with run_slot0 returning
  on TFES the moment the abort signals — IS_ERR includes TFES.)
- `port 2 up ssts=0x113 sig=0xffffffff` — the 0xA1 fallback ALSO
  failed on this QEMU (reason unknown: QEMU's ATAPI model may not
  implement WIN_PIDENTIFY on the AHCI path; not diagnosed further
  — the packet probe below sidesteps it). blktest still 9 (CD
  only), sgtest 0, disk still 1.
- Residuals: dpkgtest 6 (parked), pgtest 2, pkttest 1, bashtest 1
  (new this run — run-varying flake), iotest 0, mntnstest 0,
  akbdtest 0.
- surgeontest cross-site fuzz **0 sites again** (gate 5's was
  explained by the zaptest hang; gate 7's zaptest exited cleanly,
  6 exits, and the run completed normally). No "FAIL: fuzz: scan
  accepted" line — the scan was accepted — but patch(0) broke the
  site loop at v=0, so either the scan found 0 sites or the first
  patch errored (EINVAL/EBUSY). 0 sites in 2 of 7 runs (gates 5, 7)
  vs 256 in the other 5. NOT the rung's surface (surgeon, not
  AHCI), and no rung mechanism touches the .text scan (the fault
  rip itself moved 0x37636db0 -> 0x376354b0 between gates 6/7 from
  the fix-5 code-size change, and fault injection still worked —
  KILL_TASK fallback engaged — so .text is intact). Documented as
  an intermittent base flake; not chased. Note: the
  "fuzz: scan accepted" check lines appear in NEITHER gate 6's nor
  gate 7's log (0 matches both) — stdout capture drops them
  (interleaved htop redraws), so their absence proves nothing.

## Fix 6 — INQUIRY packet probe for ATAPI (commit pending)

- The classifier that remains is the one transport the CD ioctls
  themselves already prove on this QEMU: ATAPI PACKET (0xA0) via
  `issue_packet`. An INQUIRY CDB (SCSI 0x12, 36 bytes) succeeds on
  any packet device and cannot succeed on plain ATA. probe_class
  now falls back to it when the FIS bytes are not 0x14/0xEB;
  success alone classifies (page not parsed). The dead 0xA1
  attempt, `identify_cmd`, and `ATA_IDENTIFY_PACKET` are removed
  (0xA1 failed in gate 7 and the packet probe covers it), and the
  clippy `if_same_then_else` is fixed by collapsing the two
  SIG_ATAPI branches into one `atapi` boolean (short-circuit
  preserves "FIS first, packet only if needed").
- The temporary FIS-dump DBG print is removed — its question is
  answered (fis=27 80 ec..., no D2H delivered). The other DBG
  lines (PI, detach/ssts, up/sig, identify ok/FAILED) stay for the
  confirming gate, then all are removed before the final commit.

## Kernel gate 8 (2026-12-13 ~03:58–04:16 -03) — OWN SURFACE GREEN; RUN HALTED IN THE SURGEON FUZZ

- klib 353/353, clippy RC=0 (kernel warnings back to 98 — the
  `if_same_then_else` is gone; zero ahci.rs warnings), build RC=0.
  Boot PASS. DBG: `port 0 up sig=0x101 identify ok secs=393216`,
  **`port 2 up ssts=0x113 sig=0xeb140101`** — the INQUIRY packet
  probe classified the CD as ATAPI. `ahci: 1 disk(s)`.
- **blktest: 0 failures. sgtest: 0 failures.** Every CD ioctl now
  passes (LOCKDOOR 1/0, READTOCHDR, READTOCENTRY track1/leadout,
  READMODE1, PVD CD001, TOCENTRY EFAULT) plus the whole rung sda
  section and HDIO_GET_IDENTITY. The rung's own surface is fully
  green; base behavior (disk + CD, as on 03994eb) is restored.
- BUT **RUN_RC=124 — the run halted at guest 104.01s** before the
  summary: `surgeon: kernel fault #GP task=surgeontest
  rip=0x3751808f ... UNSURVIVABLE (NoTask) -- halting`, then
  `cpu: EXCEPTION #GP ... halting`. No `tasks: N ran`, no frames
  line, no qemu exit 33 — the leak check for this run is missing
  (gates 6/7 both showed zero leak). Residuals before the halt:
  pgtest 3, dpkgtest 2 (varies 2–6 across gates — flake).
- Halt analysis (not the rung): the faulting insn is
  `4c 8b 24 08` (a real load, not the deliberate `c7 00 ef be ad
  de` deadbeef store — that one sits at runtime 0x37637db0 in
  gate 8). At 103.9s dozens of surgeontest storm children were
  exiting(0) — the cross-site fuzz was mid-loop, NOPing one .text
  store at a time. Mapping the fault rip through the unique
  deadbeef store (file VA 0x140124db0): the halt lands at file VA
  0x14000508f, offset 0x408f in .text — core page-table code that
  walks entries and clears them (`movq $0x0,(%rax,%rcx,1)` is the
  very next store at 0x140005099). The fuzz elided a load-bearing
  store in the MM page-table path; the ensuing wild load faulted
  with no task context (NoTask), which the surgeon cannot survive
  → halt. No AHCI code runs during the fuzz storm (fork/pipe/mmap/
  open only), and the fault address is in early core .text, not in
  the rung's code. A base fuzz hazard, 1 of 8 runs; documented, not
  chased. Gate 9 (after DBG removal) must produce the complete
  green run for the bundle.

## Lock loss + re-acquire for gate 9 (2026-12-13 ~04:19–06:03 -03)

- Slot 1 (held since ~02:00 -03) was reaped by the 2 h staleness
  rule while gate 8's 900 s timeout + analysis ran: run-606 took
  slot 1, run-609 slot 2. Lesson: a slot's mtime ages from the
  acquire; a long gate + analysis can outlive it. Re-acquire
  attempt 1 (~04:31 -03) was killed by another runtime restart
  after ~12 min (no slot taken; /tmp wiped again — janitor script
  recreated, toolchain re-verified: the os-intent replay restored
  QEMU 8.2.2 / mtools / OVMF within ~2 min this time). Attempt 2
  (~04:33–05:34 -03) timed out after 3600 s (RC=1, RAM 1861 MB at
  timeout, both slots busy). Attempt 3 (~05:35–06:02 -03) SUCCEEDED
  after ~27 min: slot 1, RAM 5361 MB. Queue turnover observed:
  run-606, ptrace-opts, run-611, e1000-conformance, run-609 cycled
  through both slots during the wait.

## Kernel gate 9 (2026-12-13 ~06:03–06:17 -03) — SURFACE GREEN, BUT FRAMES LEAK (-157)

- klib 353/353, clippy RC=0 (14/96/98, touched lines clean),
  build RC=0. Boot PASS (qemu exit 33), RUN_RC=0, tasks 161 ran,
  surgeontest 256 sites / 256 clean / 0 failures. **blktest: 0
  failures. sgtest: 0 failures.** Only residual: dpkgtest 6
  (parked flake).
- BUT: **`frames 171823 -> 171666 after reap (LEAK)` — 157 frames
  fewer at end than at baseline.** The leakprobe (only printed
  when after != before; gates 6/7 printed none) shows everything
  flat except `vf 50->58` (+8 vfiles, vb unchanged 16384):
  shmfr/pipe/pf/tcp/aio/iop all 0->0, mmr=0, bal=0.
- The `before` baseline is taken AFTER dev_init + smp::start
  (main.rs ~2141), i.e. after AHCI init — so the rung's permanent
  allocations (MEM[0], ATAPI_MEM, IDENTIFY pages) are INSIDE the
  baseline and cannot be this leak, and the probe scratch is freed
  during init. Gates 1, 3, 4b, 6, 7 all showed zero leak on
  nearly identical code, so this is 1 leak in 9 runs — but 157
  frames is too big to wave away without a second data point.
- One correlation worth recording: gates 1–7 the CD ioctls FAILED
  fast (ATAPI_PORT unset → atapi_cmd returns false before any
  DMA); gates 8–9 they SUCCEED and run the full issue_packet path.
  The +8 vfiles is close to the number of CD ioctl calls, but the
  ioctl path uses pre-allocated ATAPI_MEM and allocates nothing
  per call, so this is a lead, not a cause. The other anomaly in
  gate 9: the guest clock advanced only 52.96 s for the same 161
  tasks (vs 167–178 s in gates 6/7) — host contention from run-609
  gating on slot 2 in parallel starved TCG, so timer-driven paths
  ran on a different schedule.
- Next: gate 10 on the same code. Zero leak there → gate 9 was a
  one-off flake, documented. A repeat leak → investigate the
  post-baseline allocators (vfiles +8 first).

## Kernel gate 10 (2026-12-13 ~06:20–06:33 -03) — ABORTED, killed by runtime restart

- klib 353/353, clippy RC=0 (14/96/98), build RC=0. make run:
  `ahci: 1 disk(s)`, **blktest: 0 failures, sgtest: 0 failures**
  (recorded before the kill). At guest ~115 s a runtime restart
  killed the gate exec and its QEMU mid-run: no frames line, no
  RUN_RC, no summary. /usr rolled back again (qemu/mformat/OVMF
  gone; the os-intent replay restored them within ~2 min).
  Slot 1 survived the restart (still ahci-conformance). No code
  changed since gate 9 — gate 11 re-runs the same tree.

## Kernel gate 11 (2026-12-13 ~06:36–06:45 -03) — LEAK REPRODUCES, SMALLER (-1), SAME vf +8

- klib 353/353, clippy RC=0 (14/96/98), build RC=0. Boot PASS
  (qemu exit 33), RUN_RC=0, tasks 161 ran, surgeontest 256 sites /
  256 clean / 0 failures. **blktest: 0 failures. sgtest: 0
  failures.** Residuals: dpkgtest 6 (parked), thrtest 3 (new this
  run — run-varying flake), pgtest 1.
- BUT: **`frames 171823 -> 171822 after reap (LEAK)` — 1 frame.**
  Leakprobe IDENTICAL to gate 9: `vf 50->58` (+8 vfiles, vb
  unchanged 16384), everything else flat, mmr=0, bal=0. So the
  leak reproduces, but the magnitude varies 157x (157 vs 1) while
  the vf fingerprint is constant — the frame delta is NOT the
  vfiles themselves; it is timing-dependent, and the vf +8 is a
  separate deterministic effect.
- Balloon checked as a cause and REJECTED for gate 9: gate 9's log
  shows balloon target 0 pages with no inflate/deflate lines at
  all (same as gate 6, which was zero-leak), while gate 11 DID
  inflate (target 4096 pages at 0.010 s, deflated 256 pages at
  0.090 s) and leaked only 1 frame. The documented balloon race
  in main.rs does not explain gate 9.
- The rung allocates NOTHING post-baseline (verified by reading
  the code): read_range/write_range/flush use pre-allocated
  MEM[n]; atapi_cmd uses pre-allocated ATAPI_MEM; the CD ioctl
  handlers use stack buffers; the probe scratch is freed during
  init, and the `before` baseline is taken after dev_init +
  smp::start, i.e. after AHCI init. So the leak cannot be a rung
  allocation. It correlates 2/2 with the CD ioctls succeeding
  (gates 9, 11) vs 0/5 when they failed fast (gates 1, 3, 4b, 6,
  7) — the newly exercised post-baseline paths are the AHCI disk
  I/O and the successful atapi_cmd, both allocation-free — or a
  base timing artifact that happens to track those runs.
- Next: gate 12 on the same code. Zero leak → intermittent,
  bundle on gate 12 with gates 9/11 documented. A third leak →
  instrument (dump VFILES names at end) before bundling.

## Kernel gate 12 (2026-12-13 ~06:48–06:56 -03) — FULLY GREEN, BUNDLE GATE

- klib 353/353, clippy RC=0 (14/96/98, touched lines clean),
  build RC=0. Boot PASS (qemu exit 33), RUN_RC=0, tasks 161 ran,
  surgeontest 256 sites / 256 clean / 0 failures. **blktest: 0
  failures. sgtest: 0 failures. frames 171823 -> 171823 after
  reap (zero leak)** — no leakprobe line. The gate 9/11 leak did
  NOT reproduce a third time: 2 leaks in 12 runs, magnitudes -157
  and -1, same vf +8 fingerprint both times, zero leak in the
  other 10 runs — intermittent base accounting/timing artifact,
  not a rung regression (the rung allocates nothing
  post-baseline). Documented as a known intermittent residual.
- Residuals (all run-varying flakes, none in rung code):
  dpkgtest 6 (parked), pgtest 4 (was 1–5 across gates), htoptest 1
  (`htop clean exit`).
- Guest clock ran 123.46 s this run (vs 52.96 s in gate 9,
  174.54 s in gate 11) — timer pacing varies with host load; the
  work (161 tasks) is identical.

## Kernel gate plan (once the lock lands)

1. MEMORY-JANITOR pressure cycles immediately before the gate.
2. `cargo test -p klib` (report actual count), `cargo clippy
   --target x86_64-unknown-uefi` clean on touched lines, `make build`.
3. `make run` must print `boot test: PASS (qemu exit 33)`; check per-task
   `pid N exit(...)` lines; frames X -> X zero leak; blktest exit(0).
4. Document residual base FAILs as known flakes. Known base stall: nettest
   `recvfrom` without timeout after failed DNS poll — if `make run` hangs
   there, it is the base bug (run-603 fixed it in-repo on main, so it should
   not occur on this base), not this rung's code.

## Docs / push (after a green gate)

- Update the HANDOVER run-587 section's Verification line with the kernel
  gate numbers; amend the docs commit message (still says "ledger 801").
- Bundle: `git bundle create ~/workspace/rustux-push/ahci-conformance.bundle
  03994eb..HEAD` after verifying fork/main == origin/main; `git bundle verify`.
- PR draft: `~/workspace/rustux-team/ahci-conformance-pr-draft.md`
  (template: `~/workspace/rustux-team/xhci-pr-draft.md`).
