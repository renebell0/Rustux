# lib-assoc-array re-port — FINAL OUTCOME (supersedes everything below)

**Executive summary: the re-port was executed in full, verified green against
v7.4-rc3 — and then reverted, because execution uncovered that v7.4-rc3 was
the wrong target. The original port was never outdated.**


## linux-ref repin workstream — execution scope (fresh-thread turnkey)

The repin is now fully scoped:

1. **Repair/re-clone first**: the shallow tree at ~/linux-ref is corrupted
   for tag fetching ("remove the file manually to continue" fatal on
   `git fetch --depth 1 origin tag v7.4-rc5`; v7.4-rc5 objects never land,
   and diffing rc3-vs-rc5 against absent objects produces garbage all-DIFF
   results — do not trust such output). Simplest correct path: fresh clone
   at the chosen pin (2.1 GiB, ~10 min), not surgery on the shallow state.
   NOTE the real tag format is `v7.4-rc5` not `v7.4.0-rc5` (documented in
   AGENTS.md). v7.4 FINAL DOES NOT EXIST yet — only rc1..rc5 (ls-remote
   substring match on `v7.4` is a false positive — it matches the rc tags).
2. **Pin choice**: master is the only state carrying the assoc_array
   revert as of 2026-12-05; whether rc4/rc5 carry it is UNVERIFIED (fetch
   broken). Options: (a) pin at master-snapshot-of-date — best correctness,
   moving-target reproducibility handled by recording the commit hash;
   (b) wait for v7.4 final. Recommend (a) with the hash recorded in
   docs/ports-triage.md.
3. **Sweep and triage, don't repair**: after repin, run the full
   verify-all sweep. Expect real drift flags in some ports — each one is a
   SEPARATE re-extraction decision (the assoc-array exercise proved the
   cost: one port can be a full session). CRITICAL LESSON from the
   assoc-array inversion: before re-porting ANY drifted library, check
   whether upstream master reverted the change — compare the port's
   extraction against master directly, and check cve-now for security
   content in the delta. Drift toward a transient experimental state is
   anti-value; drift toward security fixes is mandatory.
4. Ports track these upstream paths (from check-sources.sh survey):
   lib/crc/* (note upstream crc/ SUBDIRECTORY), lib/llist.c, lib/kfifo.c,
   lib/string.c, lib/xarray.c, lib/maple_tree.c, lib/rbtree.c,
   lib/seq_buf.c, kernel/printk/printk_ringbuffer.*, lib/percpu_counter.c,
   plus include/linux headers and include/crypto for sha.
5. assoc_array itself: verification should compare against MASTER, not
   the ref tree, until the pin moves past the revert — documented in
   check-sources output as known-false-positive.

## Historical execution briefing below (the rc3 re-port plan — completed
## in full, then correctly reverted; kept for the forensic lessons:
## corpus re-record discipline, harness excised_meta artifact, KTRACE
## fold-stream diffing technique)

## What actually happened upstream

1. Oct-Nov 2026: an LLM-assisted refactor series rewrote assoc_array's
   insertion/gc internals (landed in the v7.4-rc3 tag).
2. The series included two genuine CVE fixes:
   - CVE-2026-99567 (7.8 HIGH): shortcut-chaining corruption
     (`don't chain a new shortcut onto an existing one`)
   - CVE-2026-99566: gc cleanup follows a copied shortcut into the LIVE
     tree on mid-gc allocation failure; fixed by allocating the node
     BEFORE its shortcut
3. Upstream then decided to DELETE assoc_array entirely (removal patch at
   v10+; only user keyrings moving to rhashtable) — and REVERTED the
   cosmetic refactor. Current torvalds/master = original structure + the
   two CVE fixes only.
4. **The port's original extraction is byte-identical to current master**
   (verified: zero diff). It already contained both CVE fixes. There was
   never any drift — the sweep's check-sources flag was a FALSE POSITIVE
   caused by the reference tree being pinned at v7.4-rc3, a transient
   experimental state. Worse: rc3's refactored gc REINTRODUCES the
   CVE-2026-99566 alloc-order window (shortcut allocated before node).

## What the execution established (value extracted from the re-port work)

- Full rc3 re-port was completed and verified: 1284/1284 corpus cases
  green, gate passed — then correctly abandoned. The rc3 harness artifacts
  found en route (excised_meta out-of-bounds fold) are irrelevant now.
- The master-identical port re-verified green: **1383/1383 cases match**.
- Both CVE fixes confirmed present in the port by direct code inspection:
  `excised_meta[1]` parent-shortcut excision (line 742 region) and gc
  node-before-shortcut allocation with kfree cleanup ordering.
- Kept correct hygiene: compiler.h `fallthrough` macro, rust-anything.json
  root path fixes (dead Windows WSL paths), recorded-from.json artifacts.

## OPEN DEBT: the linux-ref pin problem

`~/linux-ref` is pinned at v7.4-rc3. For assoc_array this pin is wrong
(transient experiment, reverted upstream). The correct long-term pin is a
final release tag (v7.4 doesn't exist yet — only rc1..rc5) or master.
**Re-pinning linux-ref affects every port and requires a full re-sweep —
a dedicated future workstream.** Until then, assoc_array's check-sources
will report DIFFERS against rc3: a KNOWN FALSE POSITIVE — verify assoc_array
against master instead (`curl raw.githubusercontent.com/torvalds/linux/
master/lib/assoc_array.c` — byte-identical as of 2026-12-05).

## Original briefing below (historical — the plan that was executed)

# lib-assoc-array full re-port to v7.4-rc3 — execution briefing

USER DECISION (this session, explicit): full re-port to upstream v7.4-rc3,
NOT the surgical bugfix backport, NOT deprecation. v7.4-rc3 is the final
upstream version carrying assoc_array (removal patch at v10 in flight;
only in-kernel user keyrings moving to rhashtable), so a completed re-port
is permanently stable — no further upstream tracking ever needed.

## Worktree and current state — resume here

Work in `/home/zorin/.wt-nvmsix` (detached HEAD worktree; push with
`git push origin HEAD:main`). Current uncommitted working-tree state in
`ports/lib-assoc-array/`:

- `assoc_array.c`, `linux/assoc_array.h`, `linux/assoc_array_priv.h` are
  ALREADY UPDATED to byte-identical v7.4-rc3 copies (`bash check-sources.sh`
  passes). These are uncommitted working-tree changes.
- `linux/compiler.h` shim has the `fallthrough` macro added (uncommitted)
  — required, upstream refactor uses `fallthrough;`.
- `rust/wrappers-rs/rust-anything.json` root was sed-patched to
  `/home/zorin/.wt-nvmsix/ports/lib-assoc-array` (uncommitted) — keep it;
  the original committed value is a dead Windows WSL path.
- `rust/wrappers-rs/cases.jsonl` is the ORIGINAL 1383-case corpus
  (restored after a scratch re-record experiment; verify with
  `wc -l` = 1383 before starting).
- INTERMEDIATE-STATE HAZARD: verify-all currently passes (1383/1383)
  because diff only replays the Rust side against the OLD corpus — it
  does NOT compare against the new original.so. The corpus is stale
  relative to upstream. Do not commit this intermediate state as if done.

## Exact upstream delta (old extraction -> v7.4-rc3)

11 static helpers REMOVED upstream (logic absorbed into rewritten callers):
assoc_array_all_one_segment, assoc_array_delete_collapse,
assoc_array_fill_segment_cache, assoc_array_gc_ascend, assoc_array_gc_copy,
assoc_array_gc_fold, assoc_array_gc_next, assoc_array_gc_pack,
assoc_array_insert_in_node, assoc_array_insert_shortcut,
assoc_array_split_node. NO new functions added.

8 functions IDENTICAL (do not touch in Rust): assoc_array_apply_edit,
assoc_array_clear, assoc_array_destroy, assoc_array_destroy_subtree,
assoc_array_insert, assoc_array_insert_set_object, assoc_array_iterate,
assoc_array_rcu_cleanup, assoc_array_subtree_iterate (+ assoc_array_walk
internal — verify).

8 functions CHANGED, port these (small to large):
1. assoc_array_insert_in_empty_tree  39 -> 23 lines  (simplification)
2. assoc_array_cancel_edit           40 -> 44        (excised_meta handling)
3. assoc_array_delete_collapse_iterator 19 -> 33     (context struct)
4. assoc_array_insert_mid_shortcut  169 -> 169       (moderate rewrite)
5. assoc_array_delete               105 -> 196       (large rewrite)
6. assoc_array_insert_into_terminal_node 93 -> 318   (total rewrite)
7. assoc_array_gc                   56 -> 273        (total rewrite)
Both upstream versions are in `/tmp/aa-old.c` / `/tmp/aa-new.c` IF the
files survive — regenerate anytime with:
  git -C /home/zorin/.wt-nvmsix show HEAD:ports/lib-assoc-array/assoc_array.c > /tmp/aa-old.c
  cp /home/zorin/.wt-nvmsix/ports/lib-assoc-array/assoc_array.c /tmp/aa-new.c

## THE bugfix being absorbed (the point of all this)

Upstream commit 48691075b0ad "assoc_array: don't chain a new shortcut
onto an existing one" — corruption bug present since the original 2013
implementation. When a full node's leaves and new key share the node's
segment and the node is itself a shortcut target, the old code chained
shortcut->shortcut; walk then misindexes and apply_edit hits BUG_ON.
Trigger: ~16 keys agreeing on bits 0-11, one departing at bit 8 deleted
again, one more agreeing — 18 insertions + 1 deletion. The rewrite makes
the new shortcut REPLACE the existing one (inherits back pointer and
parent slot; old shortcut excised via a second excised_meta[] entry).
The Rust port currently inherits the bug — the re-port eliminates it.
A targeted regression case for exactly this trigger sequence should be
added to extra-inputs.jsonl or the corpus after the port is green.

## Why the corpus WILL fail mid-port and that is correct

The corpus digests internal tree SHAPE (canonicalised node/shortcut
layout, edit-script structure, allocation order) — the strongest possible
port-fidelity check. Any partial port mismatches both old and new.
Correct sequence:
1. Port ALL changed functions in port.rs first (no intermediate
   verification possible — digest space is all-or-nothing).
2. Re-record the corpus from the NEW original.so:
   `cd ports/lib-assoc-array/rust/wrappers-rs && mkdir -p .rust-anything`
   `gcc -O2 -fPIC -shared -w -I../.. -o .rust-anything/original.so ../../wrappers.c ../../assoc_array.c`
   `rust-anything record .` — NOTE: naive record produced only 222 cases
   vs the original 1383. Investigate how the original corpus reached 1383
   (gen-inputs.py / extra-inputs.jsonl / record flags) BEFORE overwriting;
   keep a backup `cp cases.jsonl /tmp/cases-backup.jsonl` always.
3. `rust-anything diff .` — iterate on port.rs until all cases match.
   Digest mismatches are shape mismatches: compare canonicalised
   allocation order and excision order first — the most common porting
   errors in this unit historically.
4. Full `bash verify-all.sh` green + selftest aggregate matches whatever
   the new upstream produces (the pinned aggregate comment in
   verify-all.sh refers to the old implementation — update the script
   comment with the new value; C selftest grid prints it).

## Port conventions (read port.rs first — 2124 lines)

Canonical pointer encoding shared with wrappers.c (see its header
comment): LCANON/NCANON/SCANON/EDCANON and PC_* slot-address canonicals.
The Rig struct models the static pools; alloc ordinal stream +
fail_mask drive deterministic -ENOMEM paths. Match the C allocation
ORDER exactly — digests fold it.

## Completion definition

- verify-all.sh green end-to-end with byte-identical v7.4-rc3 sources
- corpus re-recorded (target ~1383 cases or justified count) and replaying
- shortcut-chaining regression case present
- docs/ports-triage.md updated; HANDOVER entry; scoped security audit;
  commit impl+docs separately; push HEAD:main; CI green
