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
2. **Upstream-source divergence** — lib-assoc-array: `lib/assoc_array.c` and
   `include/linux/assoc_array_priv.h` DIFFER from v7.4-rc3. Either the copies
   were extracted from a different base, or upstream changed after extraction
   (docs say fixes merged before the tag are present — divergence may be
   INTENTIONAL CVE-class fixes; check the audit trail before "reverting"
   the copies to upstream!). diff the copies against the ref to classify.
3. **Wrapper-export rot** — lib-kfifo: re-record produced "960 cases (960
   threw)", diff KeyError `wrap_kfifo_seq` — the built .so doesn't export a
   symbol the recorded corpus expects. Harness export list vs cases.jsonl
   drift; investigate whether re-recording is even correct here (the record
   step may itself be broken — "960 threw" means EVERY case threw during
   record, so the C-side harness fails to load/run).

Untriaged rc=1 failures: lib-assoc-array lib-idr-radix lib-kfifo lib-llist
lib-maple-tree lib-percpu-printk lib-rhashtable lib-seqbuf lib-siphash
lib-string lib-strtox-helpers lib-xarray. Some may share root causes —
triage one per class first. int-sqrt/ has no verify-all.sh (oldest port).
