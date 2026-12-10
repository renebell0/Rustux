# migration-hardening port (run-593)

Pure decision core of cross-CPU task-migration hardening: the
predicates the kernel's tick/yield/setaffinity paths evaluate.

- `ref_mig.c` — independent C reference, written from the Linux
  semantics (`kernel/sched/core.c`: a task runs only on a cpu in
  its `cpus_allowed`; a stranded Runnable task must not resume
  outside its mask; setaffinity kicks the cpu it runs on).
  No `~/linux-ref` exists on this machine, so the reference is
  written from the semantics, not copied from a kernel tree.
- `wrappers.c` — rust-anything bridge unit over the same logic.
- `rust/mig-rs/` — the rust-anything crate (`port.rs` is the port).
- `klib/src/mig.rs` — the kernel's copy of the port (same
  semantics, `forbid(unsafe_code)`, unit tests in `mig_tests.inc`).
- `gen_cases.py` / `record.py` / `diff.py` — the record→diff
  loop over the real klib module (compiled standalone by
  `harness.rs`, which includes `klib/src/mig.rs` by path):
  `gen_cases.py` sweeps 2904 cases, `record.py` runs the C
  reference, `diff.py` requires byte-identical Rust output.

Run under the build lock (compiles C + Rust):

```sh
./verify-all.sh
```

`verify-all.sh`: gen_cases → record → diff → `rust-anything
record` (200 generated cases/fn) → `build` → `diff` → `gate`
(held-out cases included). Gate 100% required.
