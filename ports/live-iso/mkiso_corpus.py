#!/usr/bin/env python3
"""mkiso_corpus.py — synthesize minimal El Torito ISOs for the
iso-verify gate.

Builds a 64-sector ISO9660 image shaped like the Rustux demo media
(PVD, El Torito boot record + catalog with a BIOS no-emulation
default entry and a UEFI section entry, ESP.IMG + BIOSBOOT.IMG in
the root directory, hybrid MBR + GPT in 512-byte units) and applies
one corruption per case. Used by verify-iso.py; the images are
synthetic fixtures, not real media.

Usage: mkiso_corpus.py <case> <out.iso>
Cases: valid, bad-checksum, not-bootable, uefi-rba-wrong,
missing-esp, mbr-only, gpt-bad-crc, biosboot-mismatch, truncated
"""
import struct
import sys
import zlib

SECTOR = 2048
NSECTORS = 64
ROOT_SECTOR = 20
CATALOG_SECTOR = 21
ESP_SECTOR = 22
BIOS_SECTOR = 23
TOTAL512 = NSECTORS * SECTOR // 512

ESP_TYPE = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")


def dir_rec(extent, size, name: bytes) -> bytes:
    # Record length includes the pad byte when the name is even.
    total = 33 + len(name) + (1 if len(name) % 2 == 0 else 0)
    r = bytearray()
    r.append(total)
    r.append(0)
    r += struct.pack("<I", extent) + struct.pack(">I", extent)
    r += struct.pack("<I", size) + struct.pack(">I", size)
    r += b"\x00" * 7
    r.append(0)  # flags
    r.append(0)  # unit size
    r.append(0)  # interleave
    r += struct.pack("<H", 1) + struct.pack(">H", 1)
    r.append(len(name))
    r += name
    if len(name) % 2 == 0:
        r.append(0)  # pad byte when name length is even
    return bytes(r)


def _entry(boot, media, seg, systype, count, lba) -> bytes:
    e = bytearray(32)
    e[0] = 0x88 if boot else 0x00
    e[1] = media
    struct.pack_into("<H", e, 2, seg)
    e[4] = systype
    struct.pack_into("<H", e, 6, count)
    struct.pack_into("<I", e, 8, lba)
    return bytes(e)


def _gpt(total512, bad_crc=False):
    entries = bytearray(128 * 128)
    e = bytearray(128)
    e[0:16] = ESP_TYPE
    struct.pack_into("<QQ", e, 32, 0, total512 - 1)
    entries[0:128] = e
    ecrc = zlib.crc32(bytes(entries))
    hdr = bytearray(512)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x10000)
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<Q", hdr, 24, 1)
    struct.pack_into("<Q", hdr, 32, total512 - 1)
    struct.pack_into("<Q", hdr, 40, 34)
    struct.pack_into("<Q", hdr, 48, total512 - 34)
    struct.pack_into("<Q", hdr, 72, 2)
    struct.pack_into("<I", hdr, 80, 128)
    struct.pack_into("<I", hdr, 84, 128)
    struct.pack_into("<I", hdr, 88, ecrc)
    crc = zlib.crc32(bytes(hdr[:92]))
    if bad_crc:
        crc ^= 0xFFFF
    struct.pack_into("<I", hdr, 16, crc)
    return bytes(hdr), bytes(entries)


def build(case: str) -> bytes:
    img = bytearray(NSECTORS * SECTOR)

    # --- sector 0: hybrid MBR (512-byte units) ---
    mbr = bytearray(512)
    if case == "mbr-only":
        mbr[446 + 4] = 0x83
        struct.pack_into("<II", mbr, 446 + 8, 2048, 1000)
    else:
        mbr[446 + 4] = 0xEE
        struct.pack_into("<II", mbr, 446 + 8, 1, TOTAL512 - 1)
    mbr[510] = 0x55
    mbr[511] = 0xAA
    img[0:512] = mbr

    # --- GPT header + entries (512-byte units, bytes 512..17408) ---
    if case != "mbr-only":
        hdr, entries = _gpt(TOTAL512, bad_crc=(case == "gpt-bad-crc"))
        img[512:1024] = hdr
        img[1024:1024 + len(entries)] = entries
        # Backup entries + header at the end.
        img[(TOTAL512 - 33) * 512:(TOTAL512 - 1) * 512] = entries
        bh = bytearray(hdr)
        struct.pack_into("<Q", bh, 24, TOTAL512 - 1)
        struct.pack_into("<Q", bh, 32, 1)
        struct.pack_into("<Q", bh, 72, TOTAL512 - 33)
        struct.pack_into("<I", bh, 16, 0)
        struct.pack_into("<I", bh, 16, zlib.crc32(bytes(bh[:92])))
        img[(TOTAL512 - 1) * 512:TOTAL512 * 512] = bh

    # --- sector 16: PVD ---
    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[40:48] = b"RUSTUX\x00\x00"
    pvd[156:156 + 34] = dir_rec(ROOT_SECTOR, SECTOR, b"\x00")
    img[16 * SECTOR:17 * SECTOR] = pvd

    # --- sector 17: El Torito boot record ---
    br = bytearray(SECTOR)
    br[0] = 0
    br[1:6] = b"CD001"
    br[6] = 1
    br[7:30] = b"EL TORITO SPECIFICATION"
    struct.pack_into("<I", br, 71, CATALOG_SECTOR)
    img[17 * SECTOR:18 * SECTOR] = br

    # --- sector 18: terminator ---
    term = bytearray(SECTOR)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1
    img[18 * SECTOR:19 * SECTOR] = term

    # --- sector 20: root directory ---
    root = bytearray(SECTOR)
    pos = 0
    for rec in (dir_rec(ROOT_SECTOR, SECTOR, b"\x00"),
                dir_rec(ROOT_SECTOR, SECTOR, b"\x01")):
        root[pos:pos + len(rec)] = rec
        pos += len(rec)
    if case != "missing-esp":
        rec = dir_rec(ESP_SECTOR, SECTOR, b"ESP.IMG;1")
        root[pos:pos + len(rec)] = rec
        pos += len(rec)
    rec = dir_rec(BIOS_SECTOR, SECTOR, b"BIOSBOOT.IMG;1")
    root[pos:pos + len(rec)] = rec
    img[ROOT_SECTOR * SECTOR:(ROOT_SECTOR + 1) * SECTOR] = root

    # --- sector 21: boot catalog ---
    cat = bytearray(SECTOR)
    v = bytearray(32)
    v[0] = 0x01
    v[1] = 0x00  # x86
    v[4:28] = b"RUSTUX" + b"\x00" * 18
    s = sum(struct.unpack("<16H", bytes(v))) & 0xFFFF
    struct.pack_into("<H", v, 28, (-s) & 0xFFFF)
    if case == "bad-checksum":
        v[28] ^= 0xFF  # break the checksum after computing it
    cat[0:32] = v
    bios_lba = ESP_SECTOR if case == "biosboot-mismatch" else BIOS_SECTOR
    boot = 0x00 if case == "not-bootable" else 0x88
    cat[32:64] = _entry(boot == 0x88, 0, 0, 0, 4, bios_lba)
    cat[64:96] = _entry(False, 0, 0, 0, 0, 0)  # placeholder, replaced below
    hdr = bytearray(32)
    hdr[0] = 0x91  # final section header
    hdr[1] = 0xEF  # UEFI platform
    struct.pack_into("<H", hdr, 2, 1)
    cat[64:96] = hdr
    uefi_lba = BIOS_SECTOR if case == "uefi-rba-wrong" else ESP_SECTOR
    uefi_count = 0 if case == "uefi-count0" else 4
    cat[96:128] = _entry(True, 0, 0, 0xEF, uefi_count, uefi_lba)
    img[CATALOG_SECTOR * SECTOR:(CATALOG_SECTOR + 1) * SECTOR] = cat

    # --- payload extents ---
    img[ESP_SECTOR * SECTOR:(ESP_SECTOR + 1) * SECTOR] = b"\x00" * SECTOR
    bios = bytearray(SECTOR)
    bios[510] = 0x55
    bios[511] = 0xAA
    img[BIOS_SECTOR * SECTOR:(BIOS_SECTOR + 1) * SECTOR] = bios

    if case == "truncated":
        return bytes(img[:10])
    return bytes(img)


CASES = ["valid", "bad-checksum", "not-bootable", "uefi-rba-wrong",
         "missing-esp", "mbr-only", "gpt-bad-crc", "biosboot-mismatch",
         "truncated", "uefi-count0"]


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in CASES:
        print(f"usage: mkiso_corpus.py <{'|'.join(CASES)}> <out.iso>",
              file=sys.stderr)
        return 2
    with open(sys.argv[2], "wb") as f:
        f.write(build(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
