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
