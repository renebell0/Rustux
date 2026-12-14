# ports/live-iso — the live/install ISO path (rung 97, run-574)

The installer (`kernel/user/livemenu.c`) used to write an MBR-only
partition table, and the El Torito ISO had no host-side verifier at
all. This port closes both gaps. The record side is built from the
specifications and the project's own reference implementations
(same pattern as rung 82/95: an independent reference, verified
against the host and against the kernel's own reader); GPT
first/last-usable semantics were also checked against
`~/linux-ref` v7.4-rc3 `block/partitions/efi.c`.

## GPT writer — record → diff → gate

* Record: `gpt_ref.py` — independent Python implementation of the
  installer's GPT layout, from UEFI 2.10 §5.3 and `tools/mkgpt.py`
  (the kernel's own GPT test-disk builder). Same GUIDs, same
  header/entry layout, same CRC-32. `regions()` returns the five
  GPT regions; `build()` assembles a full image for small disks.
* Port: `kernel/user/gptwrite.c` — `gpt_write()` + `gpt_fit_root()`,
  included by `livemenu.c` like `mke2.c`. Protective MBR + primary
  and backup GPT, ESP (type `C12A7328-…`) + Linux root
  (`0FC63DAF-…`), first usable 34, last usable total−34. Writes go
  backup-first, protective MBR last, so a failure leaves either no
  GPT signature or a complete one. All ranges validated with
  checked arithmetic before anything is written.
* Diff: `verify-gpt.py` — 10 layouts byte-compared C-vs-reference
  (real 256 MiB install disk, ESP-only, minimum 68/69-sector disks,
  root ending exactly at last_usable, 512 MiB), 8 rejection cases
  (both sides must refuse: total < 68, zero ESP, ESP in the GPT
  area, root into the backup GPT, root overlapping ESP, u64 wrap,
  total·512 overflowing off_t), 8 `gpt_fit_root` clamp cases.
* Kernel acceptance: `gpt_scan_check.py` — line-by-line mirror of
  `kernel/src/main.rs` `gpt_scan` (+ the 0xEE switch and the MBR
  walk). Every ≥1 MiB C image must register exactly the ESP + root
  the layout describes. The mirror itself is validated against
  `kernel/src/gpt_test.img` (mkgpt.py-built, kernel-accepted):
  `p1 start=2048 count=16384 type=0x0fc63daf`.
* Harness: `gpt_harness.c` compiles `gptwrite.c` in directly, so
  the gate tests the exact code the installer ships.

Run: `gcc -O2 -Wall -Wextra -o gpt_harness gpt_harness.c &&
python3 verify-gpt.py` — 0 failures.

## El Torito verifier — `tools/iso-verify.py`

Parses a built ISO and checks the structure the Makefile's xorriso
invocation is supposed to produce: ISO9660 PVD, El Torito boot
record + catalog (validation-entry checksum, bootable no-emulation
default entry), a bootable UEFI (0xEF) entry whose load RBA is the
extent of ESP.IMG, a BIOS entry whose load RBA is BIOSBOOT.IMG,
and the hybrid MBR/GPT (protective 0xEE requires a valid GPT header
at byte 512 — 512-byte units overlaid on the 2048-byte ISO sectors
— with the alternate LBA matching the image size; absent GPT with
no 0xEE is a WARN, corrupt GPT is a FAIL).

Corpus: `mkiso_corpus.py` synthesizes minimal ISOs (valid,
bad-checksum, not-bootable, uefi-rba-wrong, missing-esp, mbr-only,
gpt-bad-crc, biosboot-mismatch, truncated, uefi-count0);
`verify-iso.py` requires the expected verdict per case. Run:
`python3 verify-iso.py` — 0 failures (10/10). The uefi-count0 case
pins a real xorriso behaviour: the El Torito sector-count field is
u16 in 512-byte units, so an ESP over 32 MiB cannot be expressed
and xorriso writes 0; firmware then sizes the ESP from its FAT
BPB. The verifier accepts count 0 for the UEFI (0xEF) entry only;
a BIOS entry with count 0 is still a FAIL.

## What this does NOT cover

* `make run-iso` apt phases: the ISO was built (353 MiB), verified
  (8 checks, 0 failures, 1 WARN: hybrid MBR type=0xef with no
  protective 0xEE/GPT on the media) and booted in QEMU/OVMF
  through a full install onto a 256 MiB disk — GPT written, medium
  ejected, installed system rebooted to login and a bash prompt
  with zero frame leak, and the written GPT inspected on the host
  (protective MBR, primary/backup headers, CRCs, ESP + root
  entries). The apt network phases of `run-iso` were not run, and
  the scripted `echo _RXOK` marker never landed in the installed
  shell (sendkey did not reach bash); login + prompt are proven,
  that exact marker is not.
* The BIOS El Torito entry still points at the 512-byte stub
  (`biosboot.img` — signature only, never executes on legacy BIOS;
  Rustux boots via OVMF/UEFI). A real BIOS bootloader is a
  separate rung.
* `iso-verify.py` reads the whole image into memory; fine for the
  353 MiB demo ISO, not for multi-GiB media.
