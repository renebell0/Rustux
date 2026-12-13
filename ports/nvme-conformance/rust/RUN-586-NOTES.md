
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
