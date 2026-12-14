# RUN-586 NOTES — rung 90, NVMe conformance (LOTE 5)

Branch: `rung/nvme-conformance` in `~/workspace/rustux-team/nvme-conformance`.
Base: upstream/main `03994eb` (verified 2026-12-12 21:32 -03, re-fetched at retoma).
HEAD: `0fa4ccbc` (7 commits).

## Docs read before iterating (hard rule)

The implementation was surveyed in the first session (see HANDOVER run-586);
no new fix was iterated in this retoma except the port-gate literals fix,
which is pure port arithmetic, not kernel behaviour. Documents read for the
rung, as recorded in HANDOVER run-586:

- Host UAPI header `/usr/include/linux/nvme_ioctl.h` (gcc printout): the real
  Linux ioctl numbers are `_IOWR('N', 0x41, 72B)` = `0xC0484E41` (ADMIN_CMD)
  and `_IOWR('N', 0x43, 72B)` = `0xC0484E43` (IO_CMD); the old Rustux
  `0x41B5`/`0x41B7` are not Linux numbers (real nvme-cli got ENOTTY).
- Upstream `drivers/nvme/host/ioctl.c` (source mirror, web) + libnvme man
  pages: return semantics — `NVME_IOCTL_ID` returns the nsid as the positive
  return value (`force_successful_syscall_return`); passthrough writes the
  CQE DW0 into the struct's `result` field (`*result = nvme_req(req)->result`).
- NVMe Base Specification §7.6.2 (shutdown notification, as implemented by
  libnvme): CC.SHN=0b10, poll CSTS.SHST==0b10, bounded spin, best-effort.
- Get Log Page CDW layout from the spec as implemented by libnvme.

## What the rung does (summary)

- Passthrough accepts Linux numbers alongside legacy spellings.
- New ioctls RESET/SUBSYS_RESET (0x4E44/0x4E45), RESCAN (0x4E46), ID (0x4E40).
- CQE DW0 captured into LAST_RESULT, written to passthrough `result`.
- Write Zeroes opcode 0x08 + BLKZEROOUT 0x127F.
- Probe validates CAP.MQES + CSTS.CFS; shutdown notification on reboot +
  suite exit.
- REAL BUG fixed: IO_CMD forced nsid `d+1` instead of bound `NSID[i]`.
- nvmtest 21 -> 35 checks (+14).

## Retoma 2026-12-12 ~21:40 -03 (this session)

- Rebase 021d3d5f -> 03994eb: 5 commits replayed clean except docs
  conflicts (HANDOVER/README/cve-matrix/cves-addressed) — resolved per
  rule (branch section/row first, main's sections/rows kept verbatim);
  cves-addressed.md briefly truncated by a greedy-regex resolver bug
  (DOTALL `.*` swallowed to EOF) — restored from main with
  `git checkout --ours`, then regenerated from the matrix.
- Semantic re-verification post-rebase: diff vs 03994eb is exactly the
  rung's files (nvme.rs, user.rs, main.rs, nvmtest.c, docs, ports);
  lstest.S untouched (no new USER_ELF); user.rs arms intact
  (0xC0484E41, nsid_of, BLKZEROOUT).
- Ledger regen: 842 -> 845 unique CVEs (CVE-2026-143288, CVE-2026-143517,
  CVE-2026-139401 added).
- Port gate (record + verify-all.sh, post-rebase):
  - record: 714 cases; C selftest 38/38 (ref_nvme: 0 failures);
    check-sources.sh ok; oracle 2781 cases 0 mismatches.
  - Gate FAILED first on `literals`: the six _IO numbers written as hex
    literals in port.rs while recorded inputs carry them as values; the
    gate does not see hex literals in the C original. Fix (port only):
    compute them via `_IO(t,nr)=(t<<8)|nr` and
    `_IOWR('N',nr,72)=(2<<30)|(72<<16)|_IO` — the way Linux builds them.
    (Also dropped the ULL suffixes on the C case labels; no semantic
    change.) Re-record + re-gate: **Gate passed** — behavior 714/714,
    diff exact, fmt/clippy/cargo-test/unsafe/lockfile all pass.
  - Commits: `8ac3d298` (port gate fix) + `0fa4ccbc` (ledger regen).
- Kernel gate: PENDING (see below).

## Kernel gate (to fill)

- klib: TBD
- clippy UEFI (touched lines): TBD
- make build: TBD
- make run: TBD (watch for the known base stall: nettest recvfrom without
  timeout after failed DNS poll — base bug, not this rung)
- nvmtest exit / failures: TBD
- frames X -> X: TBD
- residual base FAILs: TBD

## Retoma 2026-12-13 ~00:10–02:14 -03 — BLOCKED on build lock (resume agent)

- State re-verified at resume: HEAD `fa7f2b24` (notes commit from the
  2026-12-12 retoma), base upstream/main still `03994eb`, linux-ref
  v7.4-rc3, rust-anything 5.2.0. QEMU toolchain reinstalled post-restart
  (coordinator's background apt: qemu-system-x86_64, mformat, mcopy,
  /usr/share/ovmf/OVMF.fd all present).
- Docs re-verified present, no gaps: HANDOVER run-586 section (line
  15743), cve-matrix row 584, ledger 845 CVEs per `tools/cve-ledger.py`
  (incl. CVE-2026-143288 / CVE-2026-143517 / CVE-2026-139401),
  README milestone row 290. Nothing to fill.
- Kernel gate NEVER STARTED: no build slot obtained in 3 acquire
  attempts (3600 s each), per task instruction — stop and report.
  - Attempt 1 (~23:10–00:10 -03): timeout, exit 1. RAM 3171 MB,
    holders run-613 (slot 1) / seq-buf (slot 2).
  - Attempt 2 (~00:10–01:12 -03): killed by SIGTERM after ~60 min
    (runtime restart), no output; afterwards holders run-613 / run-610.
  - Attempt 3 (~01:12–02:14 -03): timeout, exit 1. RAM 5535 MB,
    holders ahci-conformance (slot 1) / migration-hardening (slot 2).
  - MEMORY-JANITOR ran before attempts 2 and 3; the 2nd cycle was
    OOM-killed at 1024 MB (by design, oom_score_adj=1000) but freed
    cache: MemAvailable 1318 -> 2987 MB. /tmp was wiped by the restart;
    the janitor script was recreated at /tmp/memory-janitor.py.
- NOT DONE (blocked, for the next resume): kernel gate (klib, clippy,
  build, make run), git bundle, PR draft. No code was changed in this
  resume; tree is exactly the verified 2026-12-12 state + this note.

## Retoma 2026-12-13 ~02:15–04:31 -03 — BLOCKED on build lock again (2nd resume agent)

- State re-verified at resume: HEAD `70e04ff1`, base upstream/main still
  `03994eb` (merge-base == upstream/main), fork/main == `03994eb`,
  linux-ref v7.4-rc3 (`EXTRAVERSION = -rc3`), rust-anything 5.2.0.
  QEMU toolchain present (qemu-system-x86_64, mformat,
  /usr/share/ovmf/OVMF.fd). Only untracked file: audit.jsonl (not
  committed, per precedent). No code changed in this resume.
- MEMORY-JANITOR ran once at start (clean 12-chunk run to 3072 MB,
  MemAvailable 5858 MB after); /tmp was wiped by a later runtime
  restart (janitor script gone — recreate before the next gate).
- Kernel gate NEVER STARTED: no build slot obtained in 3 acquire
  attempts (3600 s each), per task instruction — stop and report.
  - Attempt 1 (~02:16–02:44 -03): killed by runtime restart after
    ~28 min; exec log empty, no slot taken. Holders at kill:
    ahci-conformance (slot 1) / virtio-snd (slot 2).
  - Attempt 2 (~02:44–03:44 -03): full 3600 s TIMEOUT, exit 1
    ("timeout sin slot (RAM 3797 MB, 2 permisos ocupados)").
    Holders at timeout: ahci-conformance / virtio-snd.
  - Attempt 3 (~03:45–04:31 -03): killed by runtime restart after
    ~46 min; exec log empty, no slot taken. Holders at kill:
    ptrace-opts (slot 1) / run-609 (slot 2).
  - Slot churn observed: ahci-conformance held slot 1 from 05:00 UTC
    for 2 h until the script's own stale-cleanup freed it at 07:00:29
    UTC — run-606 took it in the same second (fair queue, faster
    waiter); then ptrace-opts ~07:24. Slot 2 cycled
    migration-hardening -> virtio-snd -> memfd-mseal -> run-609.
    RAM swung 929–5858 MB; never the binding constraint while both
    slots were held.
- NOT DONE (blocked, for the next resume): kernel gate (klib, clippy,
  build, make run), git bundle, PR draft. Cumulative lock-blocked
  time across the two resume agents: ~6 h of acquire waits, 0 s of
  gate run. The rung itself remains in the verified 2026-12-12 state
  (port gate passed, docs complete).

## Retoma 2026-12-13 ~07:32–12:28 UTC (04:32–09:28 -03) — BLOCKED on build lock again (3rd resume agent)

- State re-verified at resume: HEAD `102feee1`, base upstream/main still
  `03994eb` (merge-base == upstream/main), linux-ref v7.4-rc3
  (`EXTRAVERSION = -rc3`), rust-anything 5.2.0. QEMU toolchain present
  (qemu-system-x86_64, mformat, /usr/share/ovmf/OVMF.fd); /dev/kvm
  absent (TCG). Only untracked file: audit.jsonl (not committed, per
  precedent). No code changed in this resume.
- MEMORY-JANITOR: /tmp was wiped by runtime restarts twice this session;
  the script was recreated from scratch both times
  (/tmp/memory-janitor.py, oom_score_adj=1000, 256 MB chunks, stop on
  MemoryError / MemAvailable <80 MB / 3 GB). It ran 5 times: clean full
  runs to 3072 MB at 07:33 (MemAvailable 3676 -> 2518 MB), 10:33
  (334 -> 4916 MB), 11:11 (1932 -> 4941 MB) and 11:27
  (1459 -> 6554 MB); OOM-killed (by design) at 08:35 (1861 -> 3256 MB),
  09:16 (2321 -> 3072 MB) and 09:31 (1485 -> 3024 MB). Cache was the
  only thing it could free; the binding constraint was slots, not RAM.
- Kernel gate NEVER STARTED: no build slot obtained in 3 counted
  TIMEOUT attempts (3600 s each), per task instruction — stop and
  report. Two further acquires were killed by runtime restarts and do
  NOT count per the coordinator's rule (log empty, no slot taken).
  - Attempt 1 (~07:33–08:34 UTC): full 3600 s TIMEOUT, exit 1
    ("timeout sin slot (RAM 1861 MB, 2 permisos ocupados)").
    Holders at timeout: e1000-conformance (slot 1) / run-609 (slot 2).
    Slot churn during the wait: ptrace-opts -> run-611 ->
    e1000-conformance (slot 1); run-609 -> run-606 -> run-609 (slot 2).
  - Attempt 2 (~08:35–09:31 UTC): killed by runtime restart after
    ~56 min; exec log empty, no slot taken. NOT COUNTED. Holders at
    kill: ahci-conformance (slot 1) / run-609 (slot 2). Relaunched
    ~09:31–10:32 UTC: full 3600 s TIMEOUT, exit 1 ("timeout sin slot
    (RAM 334 MB, 2 permisos ocupados)"). Holders at timeout:
    virtio-mmio (slot 1) / run-591 (slot 2). Slot churn during the
    relaunch: e1000-conformance -> ahci-conformance -> virtio-mmio
    (slot 1); run-609 -> run-610 -> run-591 (slot 2). Slot 2 stood
    FREE ~09:16 for ~2 min but RAM was 2321–3072 MB, below the
    3300 MB slot-2 gate; run-610 took it when RAM rose to 5673 MB.
  - Attempt 3 (~10:33–11:27 UTC): killed by runtime restart after
    ~53 min; exec log empty, no slot taken. NOT COUNTED. Holders at
    kill: run-608 (slot 1) / dual-stack (slot 2). Relaunched
    ~11:28–12:28 UTC: full 3600 s TIMEOUT, exit 1 ("timeout sin slot
    (RAM 502 MB, 2 permisos ocupados)"). Holders at timeout: run-608
    (slot 1) / dual-stack (slot 2). Slot 2 stood FREE ~11:10–11:11
    and slot 1 FREE ~11:23–11:25; both were taken by other waiters
    (dual-stack, run-608) before this acquire's 15 s poll cycle
    could grab them — the same race lost 3 times this session.
    Both holders had live QEMU running at 11:03 (verified by ps),
    so neither slot was stealable as stale.
- NOT DONE (blocked, for the next resume): kernel gate (klib, clippy,
  build, make run), git bundle, PR draft. Cumulative lock-blocked
  time across the three resume agents: ~9 h of acquire waits, 0 s of
  gate run. The rung itself remains in the verified 2026-12-12 state
  (port gate passed, docs complete). Contention note for the
  coordinator: with 5+ agents on 2 slots and no fair queue, a waiter
  can lose every freed slot to a faster poll cycle even with RAM
  above threshold; the 15 s acquire poll is the losing race.

## Resume 4 — 2026-12-13 ~09:29–09:53 -03 (12:29–12:53 UTC) — PAUSED by coordinator order

- Session launch: RAM 284 MB available (very low). /tmp/memory-janitor.py
  still present (survived restarts). Verified before acquiring:
  qemu-system-x86_64, mformat, /usr/share/ovmf/OVMF.fd all present;
  rust-anything 5.2.0 present; ~/linux-ref EXTRAVERSION = -rc3;
  HEAD 52d2cae7, merge-base == upstream/main == 03994eb; audit.jsonl
  still the only uncommitted file (never commit it).
- Janitor cycle 1 (~12:30 UTC): 3072 MB held, MemAvailable 246 -> 4434 MB.
- Acquire attempt 1 (3600 s) launched ~12:31 UTC. Holders at launch:
  run-608 (slot 1) / dual-stack (slot 2). During the wait slot 2
  changed owner dual-stack -> run-614 (observed 12:39 UTC); slot 1
  stayed run-608 the whole time. No slot ever stood free during this
  session's wait (no race lost this time — simply no release).
- RAM window decayed to 859 MB by 12:49 UTC (~15 min, host refills
  cache as documented). Janitor cycle 2 (~12:50 UTC): MemAvailable
  859 -> 5197 MB, window reopened while the acquire kept polling.
- Attempt KILLED at ~12:53 UTC (after ~22 min) by the coordinator's
  temporary acquisition-pause order (2026-12-13 ~09:50 -03): lote 3
  closed 6/8 and run-572 / run-598 need draining, so all NEW lot-5
  acquisitions pause until "reanudar". Kill via process.kill (SIGTERM);
  no build-lock process left running afterwards. Verified by
  build-lock.sh status: run-608 (slot 1) / run-614 (slot 2) — run-586
  holds NO slot and no gate was running.
- This attempt does NOT count toward the 3-timeout budget: it ended by
  explicit coordinator pause, not by timeout and not by a runtime
  restart. Budget for this session remains 3 timeouts, unused.
- Kernel gate STILL NEVER STARTED: no slot obtained in resume 4.
  Gate (klib, clippy, build, make run RUN_TIMEOUT=1500 TCG), bundle
  and PR draft remain pending until the coordinator orders resumption.
  Cumulative lock-blocked time across the four resume agents: ~9 h
  22 min of acquire waits, 0 s of gate run.

## Final resume — 2026-12-13/14 (gate attempts, re-rebase, delivery)

- Found on disk: branch already rebased onto df659621 (HEAD b87014f7,
  incl. Makefile `> $@` fix), slot1 held by nvme-conformance, no QEMU
  alive, gate logs present: port 714/714, klib 403 passed, build OK,
  clippy 92 kernel warnings (0 in nvme.rs), make run killed by runtime
  drain at guest t=101.52 with nvmtest 39/40 — GET LOG PAGE errlog FAIL.
- Root cause: test encoded NUMD backwards (cdw11=1023 = NUMDU, NUMD
  0x03ff0000); fixed to cdw10 = LID | NUMDL<<16 per
  struct nvme_get_log_page_command (linux/nvme.h, v7.4-rc3). Commit
  55c0fb4d on the df659621 base.
- make run attempts (RUN_TIMEOUT=2400, TCG, no /dev/kvm): 10 total.
  nvmtest 40 checks 0 failures in runs 2,4,5,6,7. Boot PASS never
  reached: tail wedge `-bash Stopped` (runs 2 t=254.62, 5 t=419.69,
  8 t=392.78, 9 t=289.57, 10 t=530.01), mid-suite wedges (4 t=88.59,
  7 t=81.74), runtime-restart kills (1,3,6). Dual-QEMU TCG on a
  saturated host throughout; single-QEMU window attempted (run 9
  mostly solo, still wedged; second slot held by cgroups-v2/
  capabilities, solo acquire only landed after run 10 started).
  Residuals every run: non-NVMe timing flakes only (xat2test 3,
  idmaptest 4, pgtest, dpkgtest, pidns5test, surgeontest, iotest).
- Main advanced df659621 -> 49907c8e (#43 capabilities + #48 net
  merged; user.rs +1066/-274, Makefile `> $@` fix now upstream).
  Re-rebased: ledger conflict resolved by regeneration (924 -> 927),
  Makefile fix commit dropped as already upstream, no code conflicts.
  Gate on new base: build RC0, klib 403 passed, clippy kernel 93
  (0 in touched files), run 10 wedged at tail as above.
- lstest floor: 110 on both bases, unchanged by this rung (no new
  root record; 4096B getdents prefix saturated at 130, N=0, >= check).
- Delivery: bundle + PR draft prepared; boot PASS pending CI /
  a quieter host. Nothing pushed by this agent.
