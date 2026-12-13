# RCU core — `klib::rcu` (rung 67, run-580)

Real RCU semantics for klib: the read-side critical sections, grace
periods, deferred callbacks and publication primitives that the
data-structure ports so far only alias.

## What was missing

`klib::{rbtree,maple_tree,assoc_array,radix_tree,rhashtable,xarray}`
all carry RCU variants that alias the plain paths: `rb_link_node_rcu`
/ `__rb_change_child_rcu` / `rb_find_rcu` are plain assignments and
derefs, `ma_free_rcu` frees immediately, `assoc_array_rcu_cleanup`
runs synchronously, `radix_tree_node_rcu_free` / `rhashtable`'s
`call_rcu` sites free inline. There was no grace period anywhere: a
`call_rcu` freed the object while a reader could still hold it.

## What this port adds

`ports/rcu/rcu.c` + `klib/src/rcu.rs`: a `RcuState` grace-period
state machine — `rcu_read_lock` / `rcu_read_unlock` (nesting),
`rcu_assign_pointer` / `rcu_dereference` / `rcu_access_pointer` /
`rcu_dereference_protected`, `rcu_call` / `rcu_kfree` (deferred
free), `rcu_synchronize` (pollable grace-period step),
`rcu_barrier`, `rcu_get_state` / `rcu_cond_synchronize`.

## Reference provenance — from-spec model, not an extraction

`rcu.c` is NOT an extraction of `kernel/rcu/tree.c`: it is an
independent, from-spec model of the documented semantics in
`include/linux/rcupdate.h` and `Documentation/RCU/` (read-side
critical sections, `rcu_assign_pointer` / `rcu_dereference`
publication, `call_rcu` / `kfree_rcu` deferred free,
`synchronize_rcu` grace periods, `rcu_barrier`,
`get_state_synchronize_rcu` / `cond_synchronize_rcu`), reduced to
the single-CPU cooperative model the other klib ports use
(per-CPU reader counters collapse to one nesting counter, atomics
to sequential ops, the callback list to a fixed-capacity ring).
The contract is written out in full in `rcu.h`; the two places
where the model deliberately differs from upstream are documented
there: `synchronize_rcu` is a pollable single step (upstream
blocks), and the callback queue is fixed at 32 entries
(`-ENOMEM` past full; upstream grows the list).

Verification without the upstream tree follows the pattern of
rungs 82/85/97/99: the C reference is exercised by an explicit
host selftest (`selftest.c`, one assertion per guarantee) and by
the seeded record/diff pipeline — the Rust port must reproduce
the C model's digests on every recorded case, including the ten
hand-written scenarios (`wrap_rcu_scenario` S0..S9).

## Scenarios (one per guarantee)

- S0: `call_rcu` + `synchronize` with no readers fires immediately.
- S1: a reader blocks the GP; the last unlock completes it.
- S2: nested locks — the GP waits for the last unlock.
- S3: publication visible to later derefs; deref outside a read
  section warns but returns the value.
- S4: `get_state` / `cond_synchronize` advance detection.
- S5: fixed-capacity queue — 32 fit, 33rd is `-ENOMEM`; barrier
  drains all 32 in FIFO order.
- S6: unbalanced unlock is `-EINVAL` + warn.
- S7: `deref_protected` needs the update-side condition.
- S8: callbacks fire FIFO, `kfree_rcu` interleaved in order.
- S9: a callback queued during a GP waits for the FOLLOWING GP
  (the `rcu_segcblist` NEXT-segment rule).

## Adoption

`klib/src/rcu.rs` is a copy of the verified port core (minus the
record drivers), with `klib/src/rcu_tests.inc` mirroring the ten
scenarios as unit tests. The data-structure ports keep their
existing call sites for now — wiring `ma_free_rcu`,
`assoc_array_rcu_cleanup`, the rhashtable table free and the
rbtree RCU variants through a shared `RcuState` is the explicit
follow-up; the integration points are listed in `klib/src/rcu.rs`.

## Loop

```sh
./verify-all.sh   # check-sources + host selftest + build/diff/gate
```
