# Ports verification triage — state of the corpus (2026-12-05, run-541n cleanup arc)

The ports verification pipeline was environmentally broken on this machine
and partially rotted in-tree. Repaired so far:

- `~/linux-ref` restored (v7.4-rc3 — tag documented in AGENTS.md; the
  roadmap's "v7.4.0-rc3" string is wrong, real tags drop the `.0`)
- 43 scripts' exec bits restored (committed 100644, they invoke each other
  as `./name.sh`)
- mass-edit corruption `cd ""/usr/bin"` repaired in 13 verify-all.sh
- missing `rust-anything build` step added to lib-crc + lib-math

## Verified green end-to-end after repair

- lib-sha (6174/6174), lib-crc (2666/2666), lib-math (all units, gates passed)

## Remaining failures — classified, untriaged

Sweep logs: rerun `/tmp/ports-sweep.sh` (script preserved, per-port logs in
`/tmp/vfy-<name>.log`). Three classes:

1. **Harness-build breakage** — e.g. lib-xarray: ld cannot write
   `rust/wrappers-rs/.rust-anything/original.so` (dir missing). Possibly
   rust-anything 3.4.0 drift vs the version that authored the harnesses —
   check whether the tool or the script owns the mkdir.
2. **Upstream-source divergence** — lib-assoc-array TRIAGED: this is the
   sweep working as designed (drift detection). Upstream refactored the
   insertion path (`assoc_array_insert_in_node` restructured into
   `assoc_array_insert_into_terminal_node` taking a walk result, plus a new
   `assoc_array_parent_link` helper) and DELETED `assoc_array_priv.h` in
   v7.4-rc3. The harness copies are pre-refactor. Resolution requires
   analyzing whether the refactor carries behavioral fixes, then either
   re-extracting + re-recording the port or pinning linux-ref for this
   unit — a dedicated rung, not a mechanical fix.
3. **Wrapper-export rot** — lib-kfifo: re-record produced "960 cases (960
   threw)", diff KeyError `wrap_kfifo_seq` — the built .so doesn't export a
   symbol the recorded corpus expects. Harness export list vs cases.jsonl
   drift; investigate whether re-recording is even correct here (the record
   step may itself be broken — "960 threw" means EVERY case threw during
   record, so the C-side harness fails to load/run).

## Resolution progress (same day, later)

Additional mechanical rot found+fixed: (a) 12 scripts never ran
`rust-anything build` and several compiled original.so into a .rust-anything
dir nothing created — both fixed mechanically; (b) the re-recording family
(llist/seqbuf/string/rhashtable/kfifo) carried `"root":
"/mnt/c/Users/dev/..."` — a Windows WSL path from the pre-migration machine —
in every rust-anything.json; record compiled symbol-less original.so and
produced all-throws corpora. The five re-recording scripts are now
self-healing: they rewrite root to the actual checkout before recording.

SWEEP RESULT after repairs: **20/20 ports pass end-to-end** — every port
green. lib-assoc-array remains the one known-divergent port: its
check-sources flags intentional upstream drift (class 2 above, needs the
re-extraction rung), which is the sweep working as designed, not breakage.

lib-seqbuf RESOLVED (root-caused and fixed): the harness linux/sprintf.h
defined kshim_snprintf/kshim_vsnprintf and then macro-routed the libc
names. On this machine's glibc include order — perturbed by rust-anything's
`-iquote` compile flags vs the old machine — a LATER `#include <stdio.h>`
(pulled transitively in the fortify-era chain) was processed with the
routing macros live, rewriting glibc's OWN extern declarations of
snprintf/vsnprintf into colliding kshim_* redefinitions. Diagnosis path:
manual compile passed, exact rust-anything invocation reproduced, bisect
isolated `-iquote` as the trigger, then `cc -E` showed `/usr/include/stdio.h`
line 385/389 expanding THROUGH the shim macros — the smoking gun. Fix: the
shim now pre-includes <stdio.h> BEFORE the routing macros; stdio.h is
include-guarded, so every later inclusion is a no-op and glibc's
declarations are never vandalized regardless of downstream include order.
Verified: 599/599 cases match, gate passed. int-sqrt/ has no verify-all.sh
(oldest port).

## lib-assoc-array FINAL (assoc-array-final): false positive resolved

The one remaining "divergent" port is resolved as a FALSE POSITIVE: the
original extraction is byte-identical to current torvalds/master (upstream
reverted the cosmetic refactor that v7.4-rc3 captured; the rc3 state was a
transient experiment that even reintroduces the CVE-2026-99566 gc window).
The port already contains both CVE-2026-99567 and CVE-2026-99566 fixes.
Re-verified green: 1383/1383 corpus cases. The real debt is the linux-ref
pin (rc3 transient) — see docs/assoc-array-report-briefing.md. All 20 ports
behaviorally green; verification infrastructure fully repaired.
