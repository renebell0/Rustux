# RUN-585 NOTES — rung 92, e1000 conformance (LOTE 5)

## Document read (before any fix — hard rule)
- **Intel 82574 GbE Controller Family Datasheet rev 3.3 (Feb 2013)**, read
  verbatim via the Mouser PDF (`http://www.mouser.com/pdfdocs/82574datasheet.pdf`).
  What it says must happen (see `ports/e1000-conformance/README.md`):
  - RCTL §10.2.5.1: EN bit 1, UPE bit 3, MPE bit 4, BAM bit 15, BSIZE 00b = 2048 B,
    SECRC bit 26 (FCS stripped, not DMA'd, not counted in descriptor length).
  - TDH §10.2.6.7 / RDH §10.2.5.8: head pointers may only be written after a
    reset and before TCTL.EN / RCTL.EN; writing them while enabled "might
    invalidate the on-chip descriptor buffers and the hardware could become
    unstable".
  - IVAR §10.2.4.9: entry 0 = RxQ0 (bits 2:0 + bit 3 valid), entry 4 = Other
    (bits 18:16 + bit 19 valid); ICR RxQ0 = bit 20.
  - TXDCTL §10.2.6.11: reserved bit 22 "must be set to 1b for proper operation"
    — the only such bit in the datasheet.
  - Erratum 18 (spec update rev 4.1): clearing RCTL.EN mid-reception can hang
    the receive packet-buffer logic — Rustux never clears it.
- 7 real divergences vs the datasheet corrected in `kernel/src/e1000.rs`
  (see HANDOVER.md run-585 section for the full list).

## Rebase to origin/main 03994eb (2026-12-12 ~21:40 -03)
- Old base 021d3d5f → new base 03994ebb (verified `git fetch upstream`,
  `upstream/main` == `fork/main` == 03994ebb).
- Commit 1 (3c08fa8a → 27c5db65): Makefile conflict (USER_ELFS + mkinitrd
  lines) — took HEAD's lists (newer tests: idmaptest, baltest, uarttest,
  mousetest, ptrtest2, uffd2test) and inserted `e1kctest.elf` / `e1kctest`
  after migtest, as in the rung. `kernel/src/e1000.rs` auto-merged clean:
  main only added `tcp6_selftest` (run-639) after our code, no overlap.
- Commit 2 (f39a3631 → 5fc4675c): docs conflicts (HANDOVER, README,
  cve-matrix, cves-addressed) — took HEAD's blocks and re-appended the
  run-585 section/row; ledger regenerated (`python3 tools/cve-ledger.py`):
  **847 unique CVEs** (842 base + 5 new: CVE-2009-4536, CVE-2009-4538,
  CVE-2016-1981, CVE-2025-39898, CVE-2026-143400; CVE-2009-1385 was
  already ledgered). README count refs 842 → 847 (4 occurrences).
- Semantic re-verification post-rebase:
  - `lstest.S` floor is `>= 105` (`cmp $105; jae`); e1kctest makes 106
    archive records — floor still valid, no bump needed.
  - `user.rs` untouched by the rung diff; `e1kctest.c` uses `open()`
    return values, no hard-coded fds.
  - Rung code intact in merged `e1000.rs`: RCTL_SECRC, TXDCTL_RSV22,
    RX_ARMED, `rx_repost` all present.
- Pre-existing duplication in main's README (not this rung's): the line
  "into a flat ledger of N unique CVEs so far." appears twice (lines
  194–195) and the "Every rung" milestone row twice (lines 290–291).
  Left verbatim; count updated to 847 in all four.

## Port gate (re-run post-rebase, 2026-12-12 ~21:44 -03)
- `./ports/e1000-conformance/verify-all.sh`: fmt clean, cargo test 3/3,
  unsafe/stub check clean, rust-anything build OK, diff **531/531 exact**,
  gate PASSED.

## Kernel gate
- RESUME 2026-12-12 ~23:07 -03 (runtime restart killed previous agent ~23:04):
  base re-verified: merge-base == upstream/main == fork/main == 03994ebb;
  `~/linux-ref` EXTRAVERSION = -rc3; RAM 5077 MB avail at resume (dropped to
  2319 MB while coordinator's apt reinstall ran).
- audit.jsonl: TRACKED in-repo (like 4 other ports: proc-partitions-loop,
  uart-16550, udp-ipv6, userfaultfd-modes) — KEPT. Diff is one appended gate
  record from the post-rebase verify-all.sh run (2026-12-13T00:42:33Z,
  passed:true, 19/19, commit 5fc4675c). Committed with the notes.
- Ledger re-verified by regeneration: `python3 tools/cve-ledger.py` →
  "847 CVEs (12 port rows, 1457 kernel rows)", file byte-identical;
  README 847 correct (a naive grep counts 848 only because clip() truncates
  one CVE ID mid-number in a verdict — not a real CVE).
- Docs all present, no gaps: HANDOVER run-585 § (line 16078), cve-matrix
  row 606 (single occurrence), README 847 ×4, ledger regenerated.
- Env at resume: qemu/mformat/OVMF still missing — coordinator's background
  `apt-get install -y qemu-system-x86 mtools ovmf` (pid 6441) still running;
  do NOT run apt myself. Build lock: both slots held at resume
  (run-613 → cve-ledger-validation on slot 1, seq-buf on slot 2) — fair
  queue, acquire 3600 s.
- Env verified ~23:20 -03 (02:20 UTC): qemu-system-x86_64, mformat,
  /usr/share/ovmf/OVMF.fd all present; coordinator's apt install finished.
- Build-lock acquire history (run-585, 3600 s each):
  - Attempt 1 (~02:08–03:08 UTC): TIMEOUT, 2 permits held the whole hour
    (slot 1: run-613 → cve-ledger-validation; slot 2: seq-buf).
  - Attempt 2 (~03:09–04:10 UTC): TIMEOUT. Slot 2 freed once at ~03:24
    (seq-buf released) but RAM was 416 MB (< 1500 minimum) and run-611
    won the race when RAM recovered; slot 1 freed ~04:03
    (cve-ledger-validation → run-613 instantly); slot 2 churned
    run-611 → rbtree → run-610. No expropriation, no bypass.
  - Attempt 3 (~04:10–05:10 UTC): RUNNING (final allowed attempt per
    coordinator instruction; if it times out, report back with the
    acquire log and stop).
  - Attempt 3b (~04:12–05:12 UTC, relaunch of attempt 3): TIMEOUT,
    rc=1, "timeout sin slot (RAM 5737 MB, 2 permisos ocupados)" —
    slot 1: ahci-conformance, slot 2: migration-hardening at expiry.
    Slot churn during 3b: run-613 → run-612 → ahci-conformance (slot 1),
    run-610 → migration-hardening (slot 2). Every freed slot was taken
    within seconds by another waiting agent; the lock has no fair queue.
- OUTCOME 2026-12-13 ~02:13 -03 (05:13 UTC): 3 attempts exhausted
  (1 + 2 + 3b), NO SLOT OBTAINED. Kernel gate NOT RUN (klib, clippy,
  build, make run all pending). No bundle, no PR draft. Per coordinator
  instruction: STOP and report with the acquire log. Worktree state is
  committed and clean at 9421ccc3 (docs only since 5fc4675c); branch
  rung/e1000-conformance, base still 03994eb (re-verify before any
  future gate — main may have advanced by then).
- Slot holders seen during the wait: run-613, cve-ledger-validation,
  seq-buf, run-611, rbtree, run-610. RAM swung 416–5170 MB (two
  concurrent kernel rustc builds + Rogue AI experiments.py + QEMU runs).

## Kernel gate (results)

## Kernel gate — RESUME #2 (second resume agent, 2026-12-13 ~02:15–06:01 -03)
- Resume state verified at start: HEAD 23ef4824, base still 03994eb (upstream/main == fork/main == merge-base), linux-ref EXTRAVERSION = -rc3, rust-anything 5.2.0, qemu/mformat/OVMF present, RAM 5071 MB avail. Docs re-verified (HANDOVER §16078, cve-matrix row 606, README 847 ×4, ledger regenerated 847, tree clean).
- Build-lock acquire history, this agent (each 3600 s, `build-lock.sh acquire e1000-conformance 3600`):
  - Attempt 1a (~05:15–05:44 UTC): KILLED by a runtime restart ~29 min in (session proc_1af2f992ed55, no confirmed result; no slot held at recovery). Holders then: slot 1 ahci-conformance (since 05:00:29), slot 2 migration-hardening → virtio-snd (~05:37).
  - Attempt 1b (~05:44–06:45 UTC): TIMEOUT rc=1, "timeout sin slot (RAM 3797 MB, 2 permisos ocupados)". Slot 2 churned virtio-snd → memfd-mseal ~06:40; slot 1 ahci-conformance held the whole hour (1 h 45 m total, past the <1 h build norm). RAM swung 749–5641 MB.
  - Attempt 2 (~06:45–07:31 UTC): KILLED by a second runtime restart ~46 min in (session proc_634797ef0c08, no confirmed result; no slot held at recovery). Slot 1: ahci-conformance → run-606 at ~07:00–07:01 (ahci passed the 2 h stale threshold; the script's own stale cleanup freed it and run-606 won the race); slot 2: memfd-mseal → run-609 ~07:04, then run-606 → ptrace-opts ~07:25.
  - Attempt 3 (~07:31–08:22 UTC): **SLOT ACQUIRED** — "slot 1 adquirido por e1000-conformance (RAM 3916 MB)", ACQUIRE_RC=0, after ~51 min. Slot churn during it: slot 1 ptrace-opts → run-611 ~08:03; slot 2 run-606 → run-609 (run-609 took slot 2 ~07:43 and held it). RAM at acquire 3916 MB.
- MEMORY-JANITOR pressure cycles run immediately before each gate (guarded Python, oom_score_adj=1000, 256 MB chunks to 3072 MB, 10 s hold): gate1 3072 MB alloc, avail 3655 MB after; gate2 3072 MB alloc, avail 3586 MB after.
- Env incident (gate1): the runtime restarts had stripped `~/.cargo/bin` from the exec PATH — first gate attempt failed instantly (cargo: command not found, KLIB/CLIPPY rc 127, build/run rc 2). cargo itself intact at ~/.cargo/bin/cargo (rustup symlink). Re-ran with `export PATH="$HOME/.cargo/bin:$PATH"`; no reinstall needed.
- Gate 1 (pre-fix tree, 2026-12-13 08:23–08:44 UTC): klib 344/344 (KLIB_RC=0); clippy exit 0 (CLIPPY_RC=0) BUT 1 warning on a touched line — `kernel/src/e1000.rs:173:8` `msix_msg` never used (dead_code); remaining warnings pre-existing (klib 14, kernel 11 in build); `make build` exit 0 (BUILD_RC=0); `make run` boot test PASS (qemu exit 33, RUN_RC=0), 162 tasks, frames 171823 -> 171823 zero leak; e1kctest 10/10 ok, exit(0) pid 170 (MSI seen, eth0 RX at boot, 16 UDP sends, TX packets +16 / bytes +1184, MSI monotonic). nettest exit(0), no stall (slirp DNS unreachable — skip). Residuals: dyntest exit(1) (ld.so Verdef), iotest exit(1) (1 failure), tuntest exit(1) (tun poll wake), htoptest exit(1) (htop clean exit), pgtest exit(1) (2 failures, stop/cont family), baltest exit(2) (0/4 children moved cpus), busybox/dash/bash/dpkg-split exit(1) — all documented base flake classes, none in e1000 paths. Full log: /tmp/e1000-gate.log.
- Fix (commit b25eebad): `msix_msg` is a rung-added pure helper tested bit-for-bit by the port record (531 cases) but the kernel programs the MSI-X table through `pci::msix_set`, so it has no in-kernel caller by design. Added `#[allow(dead_code)]` + comment; NOT deleted (port record depends on it). Test images regenerated by the gate runs were restored (`git checkout -- *.img`); audit.jsonl gained one appended gate record (2026-12-13T08:46:02Z, passed:true, 19/19, 531/531).
- Gate 2 (final tree, 2026-12-13 08:45–08:59 UTC): port verify-all PASSED 531/531 (PORT_RC=0); klib 344/344 (KLIB_RC=0); clippy exit 0, **e1000.rs warnings: 0** (CLIPPY_RC=0; pre-existing: nv-rs-core 96, klib 14, kernel 98); `make build` exit 0 (BUILD_RC=0); `make run` boot test PASS (qemu exit 33, RUN_RC=0), 162 tasks, frames 171823 -> 171823 zero leak; e1kctest 10/10 ok, exit(0) pid 175 (same deltas: TX packets +16 / bytes +1184). Residuals (gate2): 14 FAIL lines, all documented base flake classes — pkttest/tuntest/pidfdtest poll-wake timing, pgtest stop/cont family, dpkgtest install cascade (5 lines), baltest SMP spread, SA_RESTART poll EINTR; exit(1)s: busybox x2, dash, bash, pgtest x2, pidfdtest, pkttest. Logs: /tmp/e1000-gate2.log (summary), /tmp/e1000-{port2,klib2,clippy2,build2,makerun2}.log (per-step).
- Docs updated with gate results: HANDOVER run-585 Verification + Audit lines, cve-matrix row 606 (needs_validation → DONE), this file.
- OUTCOME: kernel gate GREEN on the final tree. Bundle + PR draft follow.

## Toolchain / env
- rust-anything 5.2.0 (`~/.cargo/bin/rust-anything`); `~/linux-ref`
  EXTRAVERSION = -rc3 (v7.4-rc3) verified before starting.
- After a VM restart qemu/mtools/OVMF were missing; another lot's
  `apt-get update` (pid 7645) held the apt lock at rung start — waited
  for it rather than fighting it. Coordinator 2026-12-12 ~21:50 -03:
  reinstalled + verified — `/usr/bin/qemu-system-x86_64`,
  `/usr/bin/mformat`, `/usr/share/ovmf/OVMF.fd` all present (re-verified
  00:50 UTC). Do NOT re-run apt-get install unless something is missing
  (dpkg lock contention across lots). RAM recovered to 5376 MB
  available by 00:50 UTC.
