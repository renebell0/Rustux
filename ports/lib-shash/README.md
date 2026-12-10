# lib-shash — crypto/sha*.c: shash registration glue

Rust port of the SHA shash registration glue: `crypto/sha1.c` (SHA-1 +
HMAC-SHA1), `crypto/sha256.c` (SHA-224/256 + HMAC) and `crypto/sha512.c`
(SHA-384/512 + HMAC), as the 10 `shash_alg` tables the kernel's crypto API
registers. The SHA library itself (`sha1.c`, `sha256.c`, `sha512.c`) is the
same vendored copy lib-sha verified; this rung ports only the glue on top
of it — the tables, the tfm/desc model, `setkey`/`init`/`update`/`final`/
`digest`/`export`/`import`/`export_core`/`import_core`, and the
`mod_init`/`mod_exit` registration entry points.

## Layout

- `crypto/sha1.inc`, `crypto/sha256.inc`, `crypto/sha512.inc` — the glue
  sources (`.inc` so the record compile set does not compile them twice;
  each is compiled exactly once, in `glue_sha*.c`).
- `glue_sha1.c`, `glue_sha256.c`, `glue_sha512.c` — accessor TUs exposing
  each table read-only (`shash_sha*_algs`) plus `mod_init`/`mod_exit`.
- `glue_access.h` — the accessor declarations.
- `crypto/sha1.h`, `crypto/sha2.h`, `crypto/hmac.h`,
  `crypto/internal/hash.h`, `fips-sha.h`, `linux/*.h` — harness shims for
  the headers the glue touches.
- `sha1.c`, `sha256.c`, `sha512.c` — the SHA library, byte-identical to
  `ports/lib-sha/sha*.c` (checked by `check-sources.sh`).
- `wrappers.c` — 6 scalar exports driving the glue through its own tables.
- `rust/wrappers-rs/` — the Rust port (`src/port.rs`), bridged by
  rust-anything.
- `selftest.c` — independent checks: table fields for all 10 algs,
  canonical digest/HMAC vectors, streaming == one-shot at the pad edges,
  export/import and export_core/import_core round-trips (including the
  by-design divergence of an unaligned core split), HMAC ostate restore,
  zero-message hashes.

## The tfm/desc model

A test tfm owns a key area (`cra_ctxsize` bytes, max 128 for hmac-sha512)
and each test desc owns a ctx area (`descsize` bytes, max 272 for
hmac-sha512). Both areas are memset to zero before use, so the export
memcpy (which copies whole structs, padding and stale buf bytes included)
is deterministic on both sides.

Two layout facts the port must reproduce exactly (both caught by the
record/diff, not by inspection):

- `sizeof(struct hmac_sha1_ctx)` is **120**, not 116: the 116-byte body
  rounds up to the struct's 8-byte alignment. The last 4 bytes are
  trailing padding, always zero; the Rust fold covers all 120 bytes.
- The export blob's partial byte sits at **statesize − 1** (the inner sha
  ctx size: 96/104/208), not at `descsize` — for HMAC the desc is larger
  (120/136/272) but the blob is still the inner ctx plus one byte. The
  import adds that byte back to `bytecount` (`bytecount_lo` for SHA-512).

## Reconstructed tails

Two upstream files arrived truncated by the page fetch and were completed
following the sibling pattern verbatim (noted in the `.inc` comments):
the `crypto_sha256_mod_init`/`mod_exit` boilerplate in `sha256.inc`, and
the `crypto_hmac_sha512_export`/`import`/`export_core`/`import_core` +
table entry + boilerplate in `sha512.inc`. The selftest drives HMAC-SHA512
through the table (setkey / digest / export-import round-trip), so a
reconstruction error fails loudly there and in the record/diff.

## Verification

```sh
./verify-all.sh   # check-sources -> C selftest -> build -> diff -> gate
```

- `check-sources.sh`: byte-diff vs `$LINUX_REF` (default `~/linux-ref`,
  base v7.4-rc3); best-effort while the tree is absent, plus the in-tree
  identity check of `sha*.c` against `ports/lib-sha/`.
- `selftest.c`: all checks passed (canonical vectors, round-trips, tables).
- `rust-anything record`: 1118 cases, 0 threw.
- `rust-anything diff`: 1118/1118 exact.
- `rust-anything gate`: 18/19 checks pass; the `size` check (5.1x) is a
  known false positive of the heuristic — see below.

## Gate note: the `size` check

The gate counts 2108 effective lines of Rust against 417 effective lines
of C in `wrappers.c` alone (5.1x, over its 3x bar). It does not count the
1006 effective lines of C library (`sha1.c` + `sha256.c` + `sha512.c`) that
`wrappers.c` calls into and that the port necessarily contains, nor the 51
of the `glue_sha*.c` accessors: the glue cannot be exercised without the
SHA contexts, the HMAC preparekey/init/final paths and the compression
functions. Counting the whole C side the port mirrors (1474 effective
lines), the ratio is 1.43x.
The SHA core itself is the lib-sha core verbatim, which passed its own
record/diff 6174/6174. There is no smaller faithful port: every function
in the core is live (clippy reports zero dead code) and the glue needs all
five hashes plus all five HMACs. No waiver mechanism exists in
rust-anything 5.2.0 for this check, so it is recorded here as a documented
deviation, not hidden.

`recorded-from.json` is committed deliberately (unlike lib-sha, where it
is absent and the gate's `recording` check fails on a fresh checkout):
it is the 292-byte fingerprint that lets the gate verify the 1118-case
recording in CI. `Cargo.lock` is committed for the same reason.
