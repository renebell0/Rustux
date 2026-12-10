#!/usr/bin/env python3
"""Generate cases.txt: the decision matrix for the memfd/mseal port.

Every row is inputs only — the expected outcome is computed by
oracle.c (upstream rule, from the host record) and by port.rs (the
Rustux kernel logic), and diff.py requires the two to agree.
"""
import itertools

lines = []

# mseal: flags, aligned, len0, overflow, inwin, endinwin, committed.
# 2**7 = 128 combinations — the validation logic, exhaustively.
for i, (fl, al, l0, ov, iw, ew, cm) in enumerate(
        itertools.product([0, 1], repeat=7)):
    lines.append(f"mseal-{i:03d} mseal {fl} {al} {l0} {ov} {iw} {ew} {cm}")

# secretmem op gates (host-verified errnos in record/host-record.log).
ops = ["read", "write", "read0", "write0", "pread", "pwrite", "lseek",
       "ftruncate_grow", "ftruncate_same", "ftruncate_shrink",
       "fallocate", "readahead", "sendfile", "splice_in", "splice_out",
       "copy_in", "copy_out", "get_seals", "add_seals",
       "mmap_priv_r", "mmap_priv_rx", "mmap_shared_r", "mmap_shared_rx"]
for j, op in enumerate(ops):
    lines.append(f"secret-{j:02d} secret {op}")

# madvise seal rule: advice, sealed, writable.
for k, (adv, sealed, wr) in enumerate(itertools.product(
        [0, 4, 8, 9, 10, 18], [0, 1], [0, 1])):
    lines.append(f"madvise-{k:02d} madvise {adv} {sealed} {wr}")

# memfd_create flags -> errno + birth seals.
for m, fl in enumerate([0, 1, 2, 3, 4, 8, 10, 16, 18, 24, 0xffff]):
    lines.append(f"mfdcreate-{m:02d} mfdcreate {fl}")

# add_seals: current seals, arg -> errno + new seals.
for n, (cur, arg) in enumerate(itertools.product(
        [0, 0x01, 0x0f], [0x01, 0x02, 0x08, 0x10, 0x20, 0x40, 0x21])):
    lines.append(f"addseals-{n:02d} addseals {cur} {arg}")

# chmod on a memfd: seals, old perm bits, new perm bits ->
# memfd_check_seals_mode (CVE-2026-99579): any exec-bit change
# while F_SEAL_EXEC stands is EPERM.
for p, (se, old, new) in enumerate(itertools.product(
        [0, 0x20, 0x3e], [0o666, 0o777, 0o600],
        [0o600, 0o644, 0o700, 0o755, 0o777])):
    lines.append(f"chmod-{p:02d} chmod {se} {old} {new}")

with open("cases.txt", "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"{len(lines)} cases")
