# bitmap-alloc — `bitmap_{alloc,zalloc,free,devm_*}` (rung 66, run-579)

The kmalloc glue of `lib/bitmap.c`: `bitmap_alloc`, `bitmap_zalloc`,
`bitmap_alloc_node`, `bitmap_zalloc_node`, `bitmap_free`,
`devm_bitmap_alloc`, `devm_bitmap_zalloc` (+ the static
`devm_bitmap_free` action). This is the half of `lib/bitmap.c` that
`ports/lib-bitmap` deliberately left out — its `klib::bitmap` header
says the allocator glue "arrives with the kmalloc port (wave 1), not
here" — and it lands with this rung.

## Layout

- `bitmap_alloc.c` — the glue span of `lib/bitmap.c` (lines 753-816 of
  the `ports/lib-bitmap` extraction, base v7.4-rc3), byte-identical;
  see `check-sources.sh`.
- `linux/` — the harness shims copied from `ports/lib-bitmap/linux`,
  except `linux/slab.h`, which adds exactly the `MODEL_MAX_BYTES`
  (1 MiB) cap on `kmalloc_array` (checked by `check-sources.sh`).
- `wrappers.c` — 11 scalar wrappers with u64 digests (no raw pointers
  cross the bridge).
- `rust/wrappers-rs/` — the rust-anything crate (`src/port.rs` is the
  port; `src/lib.rs` the C ABI exports; `cases.jsonl` the recording).

## What the diff proves — and the model boundary

Proven: the `BITS_TO_LONGS(nbits)` word count (64-bit division — see
below), `__GFP_ZERO` propagation (`zalloc` zeroes, `alloc` does not
promise it), `kmalloc_array` overflow -> NULL, the node argument
ignored on UMA, devm register-or-free-on-failure, devm release running
every registered action, and `bitmap_free(NULL)` as a no-op.

Not proven (out of scope by construction): `malloc`/`free`
themselves are the host's in both the C harness and the Rust port
(`Box<[u64]>`); the in-kernel `kmalloc` is `kernel/src/kalloc.rs`,
verified separately. The wrappers verify sizes, zeroing, writability
(via a deterministic poke pattern) and devm action-table state.

Two verified facts worth knowing:

- `BITS_TO_LONGS(UINT_MAX)` is **67108864 words (512 MiB), not a wrap
  to 0**: `BITS_PER_TYPE(long)` is `size_t`, so the division runs in
  64-bit. There is no nbits sanity check upstream; those requests
  return NULL (OOM upstream, the model cap here).
- `nbits == 0` hands back a zero-length allocation (`kmalloc_array(0,
  8)` -> `malloc(0)`, non-NULL on glibc) on both sides.

## Model bound

`kmalloc_array` returns NULL above 1 MiB (`MODEL_MAX_BYTES`, in
`linux/slab.h` and mirrored in `src/port.rs`). Host malloc would
otherwise overcommit multi-hundred-MB requests and `calloc` would
touch them; upstream's behaviour at those sizes is "NULL on OOM",
which the cap models deterministically. All normal cases are far
below it (nbits <= 512 -> <= 64 bytes).

## Run

```sh
./check-sources.sh   # extraction + shim identity
./verify-all.sh      # build + diff + gate (replays cases.jsonl)
```

Record (regenerates `cases.jsonl`; edge inputs live in
`rust/wrappers-rs/edge-inputs.jsonl`):

```sh
cd rust/wrappers-rs
rust-anything record . --count 200 --inputs edge-inputs.jsonl
rust-anything build .
rust-anything diff .
rust-anything gate .
```

## Adoption

- `klib::bitmap`: pure size helpers (`bitmap_alloc_words`,
  `bitmap_alloc_bytes`, `kmalloc_array_bytes`) + unit tests.
- `kernel/src/bitmap_alloc.rs`: the glue over `kalloc::kmalloc` /
  `kmalloc_zalloc` / `kfree`, plus `kmalloc_array[_node]` in
  `kernel/src/kalloc.rs` and a minimal `Devm` action-list model
  (Rustux has no `struct device` yet; the action list is the half of
  devm that exists until the driver model lands). Boot selftest in
  `bitmap_alloc_selftest()`, called from `main.rs` next to the slab
  selftest.

## Verification (run-579)

- `rust-anything record`: 1679 cases, 0 threw (200 generated per
  function + 120 hand-written edge inputs; `free_null`/`free_seq`
  deduplicate to 17 each).
- `rust-anything diff`: **1679/1679 exact**.
- `rust-anything gate`: **passed** (fmt, clippy no warnings, cargo
  test, unsafe 22 uses all with `// SAFETY:`, size 1.2x, no literals,
  no spawns, recording unchanged, every export covered). Held-out
  skipped by the tool (C ABI ports have no fuzz held-out check).
- `cargo test -p klib`: 332 passed, 0 failed (331 baseline + 1 new
  `alloc_sizes`).
