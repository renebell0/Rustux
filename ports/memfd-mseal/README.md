# ports/memfd-mseal — decision port for the memfd_secret/mseal rung

The kernel's decision logic for this rung (mseal validation, the
secretmem op gates, the madvise seal rule, memfd_create flags and
F_ADD_SEALS) is pure errno arithmetic, so it ports as a decision
table rather than a C-file port: `oracle.c` is the upstream rule,
`port.rs` is the Rustux kernel logic, and `diff.py` requires the
two to agree on every generated case.

## Layout

- `record/` — the host record: `memfd-oracle*.c` + `micro.c` probe
  the live host kernel (7.0.0-56-generic) with real syscalls, and
  `host-record.log` is their captured output (108 lines);
  `oracle5.c`/`oracle6.c` + `oracle5-6.log` cover the fchmod/
  exec-seal rule (CVE-2026-99579). This is the ground truth the
  rules below encode; `~/linux-ref` does not exist on this machine,
  so there is no tree-diff leg.
- `gen_cases.py` — generates `cases.txt` (inputs only): 128 mseal
  validation combinations, 23 secretmem op gates, 24 madvise
  seal-rule combinations, 11 memfd_create flag sets, 21 add_seals
  pairs, 45 chmod exec-seal combinations — 252 cases.
- `oracle.c` — upstream rule, from the host record plus
  mm/madvise.c `can_madvise_modify`, mm/secremem.c and
  include/linux/memfd.h `memfd_check_seals_mode`.
- `port.rs` — the Rustux logic, mirroring kernel/src/user.rs
  (sys_mseal, the secretmem gates, range_sealed_nowrite,
  fd_memfd_create, F_ADD_SEALS, memfd_exec_seal_blocks).
- `expected.txt` — the committed record: oracle output on
  cases.txt. diff.py requires oracle == port == expected.
- `diff.py` — builds both, replays cases.txt, compares.
- `verify-all.sh` — gen + diff + `rustfmt --check port.rs`.

## Run

```sh
bash verify-all.sh   # expect: diff: 252/252 cases match
```

## Notable host-verified facts (see record/host-record.log)

- mseal over unmapped memory is ENOMEM, not ENOENT (wild,
  just-unmapped, hole-spanning and overflowing addresses alike);
  an unaligned len seals the rounded range (no EINVAL).
- madvise DONTNEED/FREE on a sealed *writable* anon range succeeds
  and discards; only a sealed *read-only* anon range EPERMs, and
  only for discard advice (FREE/DONTNEED/REMOVE/DONTFORK/WIPEONFORK).
- secretmem: mode 0600, link "/secretmem (deleted)", no seals API
  (EINVAL), read/write EINVAL, pread/pwrite/lseek ESPIPE, ftruncate
  only grows, fallocate EOPNOTSUPP, MAP_PRIVATE EINVAL, PROT_EXEC
  EPERM; MAP_SHARED works upstream but is ENODEV in Rustux (no file
  writeback — the same refusal every file-backed MAP_SHARED gets).
- MFD_NOEXEC_SEAL births seals 0x20 alone (not 0x21) and mode
  0666 (exec stripped); a plain memfd is born 0777. EXEC and
  NOEXEC_SEAL together EINVAL; F_ADD_SEALS(F_SEAL_EXEC) lands
  seals 0x3e (the implied-seal order, CVE-2026-63952).
- F_SEAL_EXEC is enforced at exec time only — RX mappings of an
  EXEC-sealed memfd map fine.
- chmod/fchmod while F_SEAL_EXEC stands (CVE-2026-99579,
  memfd_check_seals_mode): ANY change to the exec bits EPERMs —
  adding or removing them; a chmod that leaves them alone passes
  (NOEXEC_SEAL memfd: fchmod 0700 EPERM, 0600 ok, 0700 EPERM
  again; ADD-EXEC memfd mode 0777: fchmod 0755 ok, 0600 EPERM).
  The ACL vector is n/a by construction in Rustux: fs_setxattr
  never syncs the file mode from a POSIX ACL.
