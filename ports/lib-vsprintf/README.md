# lib/vsprintf.c — the real printf

Rust port of Linux `lib/vsprintf.c` (tag **v7.4-rc3**) plus its
`simple_strto*` helpers, bridged with rust-anything. This replaces the
interim mini-vsnprintf in `klib::fmt`.

## Sources

`~/linux-ref` (v7.4-rc3, `EXTRAVERSION = -rc3` verified) exists on this
machine; the files below were fetched individually from
`raw.githubusercontent.com/torvalds/linux/v7.4-rc3/...` and `check-sources.sh`
diffs them byte-for-byte against `$LINUX_REF` (8/8 identical at gate 3).

| file | sha256 |
| --- | --- |
| `lib/vsprintf.c` (3749 lines) | `613a57da17080b01bdf5ee1098e2e220950c50aecca29c899f409948b7aa1068` |
| `lib/kstrtox.c` | `62d78d266ff162062f68518e3679fbb7ff79f14e45a8a9aa1891ba7e95a094c2` |
| `lib/string_helpers.c` | `674e41d0f69f197783bc6970fd887a52e2cd92ff7956ac6b2d0bb700c2969535` |
| `lib/hexdump.c` (hex tables; `lib/hex.c` does not exist at this tag) | `8dc7763f4e57463bdd71dbc6c07dabc75c01ac42413c1ae09073794e859c7f2b` |
| `lib/uuid.c` | `bcb3dce5754b705a10fafcb50c9d40ccc54e280e487beddeaa74a4aa1784d357` |
| `lib/crypto/siphash.c` | `0810315533525d0c25528a72a0c7a086b37fcdbb39b3460ab6bc85fe11778a10` |
| `kernel/time/timeconv.c` (`time64_to_tm`) | `c69e1127e005532b2539171d8f379a5c3301d58a515878dfe5316ae9caad54c8` |
| `include/linux/sprintf.h` | `72a0226d5631211916ccce67a50033e53f0bba043ca39823d4f346179ecff9df` |
| `include/linux/vsprintf.h` | does not exist at v7.4-rc3 (404) |

Vendored from sibling ports (not re-typed): `kstrtox.c/h`,
`string_helpers.c`, `ctype.c`, `hexdump.c`, `siphash.c` (+ headers)
from `lib-strtox-helpers` / `lib-siphash`; `errname.c` from
`lib-errname` with exactly one change — `static` dropped from
`errname()` (the table is port-local, not byte-identical to upstream).

## Harness config

LP64 x86-64, `-DCONFIG_64BIT=1`, and NO `CONFIG_BLOCK`,
`CONFIG_KALLSYMS`, `CONFIG_HAVE_CLK`, `CONFIG_RUST`, `CONFIG_OF`,
`CONFIG_BINARY_PRINTF`. Consequences: `%pS/%ps/%pB` fall back to hex;
`%pg` not compiled; `%pC`/`%pA`/`%pO` print error strings;
`vbin_printf`/`bstr_printf` not compiled.

## Scope

In: `vsnprintf`, `vscnprintf`, `vsprintf`, `snprintf`, `sprintf`,
`scnprintf`, `num_to_str`, `simple_strtoull/strtoul/strtol/strtoll`,
`format_decode`, `number`, `put_dec*`, `special_hex_number`,
`move_right`, `widen_string`, `string*`, `pointer_string`,
`default_pointer`, `ptr_to_id`, `ptr_to_hashval`, `restricted_pointer`
(`%pK`), `%pM/m`, `%pI/i`, `%pIS`, `%pE`, `%pU`, `%ph`, `%pb/%pbl`,
`%p4`, `%pN`, `%pa`, `%pV`, `%ptR/S/T`, `%pG` (placeholder tables,
see below), `%pR/%pr/%pra`, `%pd/%pD`, `%pf`, `%pe`, `%pus/%pks`,
`%px`, `%p` (hashed).

Out: kallsyms-backed symbols, `bdev_name` `%pg`, `clock` `%pC`,
`device_node_string` `%pO`, `rust_fmt_argument` `%pA`,
`vbin_printf`/`bstr_printf`, `vsscanf`/`sscanf` (compiled on the C
side, no wrapper yet — follow-up unit).

## Determinism contract

Two pointer domains, never mixed. VALUE pointers are small integers
cast to pointers — only hashed (`%p`/`%pK`), printed raw (`%px`),
symbolized (`%pS`, no-kallsyms hex), or err-decoded (`%pe`). POOL
pointers are real pointers into `data`/`strpool`/fake objects — only
dereferenced by extensions printing CONTENT, never the address itself.

The `%p` hash key is fixed per load: `get_random_bytes` in
`wrappers.c` is a fixed-seed xorshift stream (seed
`0x7673707269665f6b`, byte `i = (s >> 32) & 0xff`), reset on every
call; the constructor fills the 16 key bytes from it. The Rust port
derives the same bytes (`PTR_KEY` in `port.rs`). Verified
independently: Python SipHash-2-4 with that key gives low32
`3c085115` for pointer `0x1234`, matching the C `%p` output
`000000003c085115`.

Each wrapper returns one order-sensitive FNV-1a digest folded over
each call's return value, then the whole output buffer (stale bytes
included), then `klog`.

## Build gotchas (in `verify-all.sh`)

- `-I.` ONLY, never `-Ilinux` (the shims shadow glibc headers).
- Fortify off + `-fno-builtin-snprintf/...`: gcc otherwise rewrites
  the kernel `snprintf` calls to glibc `__snprintf_chk`, which
  aborts on the `%n` corpus cases. Ubuntu's gcc defaults to
  `_FORTIFY_SOURCE=3`, so the `-U_FORTIFY_SOURCE
  -D_FORTIFY_SOURCE=0` flags are load-bearing, not belt-and-braces:
  a `.so` built without them silently gains `__snprintf_chk` (from
  `hex_dump_to_buffer`), `__memcpy_chk`/`__stpcpy_chk`, segfaults
  on the `%s`-with-bad-pointer cases instead of printing
  `(efault)`, and diverges on other cases. `verify-all.sh` fails
  the build if any `*_chk` symbol other than `__stack_chk_fail`
  shows up in `nm -D original.so` (found 2026-12-10: run 4's
  `.so` was polluted this way — 197/531 record cases SIGSEGV —
  while a rebuild with the same flags was clean). Root cause:
  `rust-anything record` REBUILDS `original.so` itself with `cc`
  + `$CFLAGS` (defaults `-shared -fPIC -O1 -w -lm`), so the
  fortify-off flags must ALSO be exported in `CFLAGS` before the
  record/build/diff/gate calls, or the recording itself runs
  against a fortified `.so`. Verified: with `CFLAGS` set, record
  gives 531 cases, 0 threw.
- `-Wl,-Bsymbolic-functions` on the `.so`: the harness redefines
  libc names (`snprintf`, `sprintf`, `vsnprintf`, ...); without it
  the dynamic linker binds the harness's own calls to glibc
  (interposition) and `%n` segfaults.

## `%pG` placeholder

`format_flags`/`format_page_flags`/`flags_string` are ported, but
`pageflag_names`/`gfpflag_names`/`vmaflag_names` are empty and
`PAGEFLAGS_MASK` plus all field widths are 0, so `%pG` prints just
the number / `0x...()`. C and Rust agree on this placeholder form.
Follow-up: `gen-flag-tables.py` expanding `__def_*_names` from
`include/trace/events/mmflags.h`.

## Behavior changes vs the interim `klib::fmt`

- Negative `*` precision is clamped to 0 (real kernel); the shim
  kept it as "omitted" (glibc semantics).
- Unknown conversions (`%n`, `%f`, `%q`, trailing `%`) STOP the
  format (return chars so far); the shim printed them literally.
- `%p` is the SipHash of the pointer, 16 hex digits, NO `0x`
  prefix; the shim printed `0x<hex>`.

## Loop

```sh
./verify-all.sh            # check-sources, selftest, original.so, record/build/diff/gate
./check-sources.sh         # source identity (skips cleanly without ~/linux-ref)
/tmp/lib-vsprintf-selftest # 34 hand-verified checks (build in verify-all.sh)
```

## Gate 3 (run-642, 2026-12-12, base origin/main 03994eb)

Adopted into `klib`: the engine portion of `port.rs` (lines 1–2845)
lives in `klib/src/vsprintf.rs`; `klib/src/fmt.rs` is now a thin compat
layer keeping the `Arg` enum and `vsnprintf(dst, fmt, args) -> i64`.
`cargo test -p klib`: **359 passed, 0 failed** (was 344 before the
adoption; +15 tests: 12 vsprintf + `%pE` ctype + dentry live-read +
2 updated seqbuf expectations).

Gate-3 fixes (all proven by per-op trace bisection): `%pE` uses the
kernel `_ctype` table (bytes 160–255 printable, 128–159 not);
dentry/fwnode names are live strpool reads, not snapshot copies;
`bodies[]` harness OOB (17th `"0"` added); `%pI4h` endianness shim
(`__BIG_ENDIAN` no longer defined); klib copy boundary corrected to
line 2845. Two seqbuf expectations updated to match the kernel
(`FIELD_WIDTH_MAX` clamping; `print_hex_dump` prints the `%p` hash).

Verification: check-sources 8/8 identical; C selftest 34/34; record
531 cases, 0 threw; diff 531/531 exact; `rust-anything gate` behavior
531/531 pass (only FAIL is the `size` heuristic — the gate's C baseline
is `wrappers.c` only, 710 lines, vs 6672 lines of C covered by the port).
Clippy UEFI exit 0, 0 warnings on touched lines. `make build` exit 0;
`make run` boot PASS (qemu exit 33), 161 tasks, frames 171813 -> 171812
(1-frame intermittent leak, same pattern as run-641), 12 residual base
FAILs (idmaptest ×4, iotest ×1, dpkgtest ×7) outside this surface.
CVE sweep: CVE-2026-31630 checked (ISATAP `%pISpc` implemented, pinned
by test, safe by construction via `SBuf<64>`); CVE-2025-38528 N/A (no
BPF bprintf path). Ledger 842 → 844 CVEs.
