#!/usr/bin/env python3
"""gpt_scan_check.py — mirror of the kernel's partition scan.

Re-implements kernel/src/main.rs `gpt_scan` (+ the MBR walk and the
protective-MBR 0xEE switch at the `rustux: ext2: disk adapter`
site) predicate-for-predicate, so a disk image produced by the
installer's GPT writer can be proven acceptable to the kernel
without booting it. Any divergence between this mirror and the
kernel is a bug in the mirror — the two were compared line by line
against main.rs at run-574.

Usage: gpt_scan_check.py <disk.img> — prints the registered
partitions as `pN start=<lba> count=<sectors> type=<u32>` (the same
(start, count, ptype) triples the kernel registers) and exits 0
when at least one partition registers, 1 otherwise.
"""
import struct
import sys
import zlib

SECTOR = 512


def crc32(data: bytes) -> int:
    # klib crc32_le(!0, data) negated == zlib.crc32 == standard CRC-32.
    return zlib.crc32(data) & 0xFFFFFFFF


def _overlaps(parts, first, count):
    end = first + count
    for (s, c, _t) in parts:
        if c == 0:
            continue
        se = s + c
        if first < se and s < end:
            return True
    return False


def gpt_scan(img: bytes, total: int):
    """Return [(start, count, type_u32)] or [] on any rejection."""
    hdr = img[SECTOR:2 * SECTOR]
    if len(hdr) < SECTOR or hdr[:8] != b"EFI PART":
        return []
    rd32 = lambda o: struct.unpack_from("<I", hdr, o)[0]
    rd64 = lambda o: struct.unpack_from("<Q", hdr, o)[0]
    hsz = rd32(12)
    if not 92 <= hsz <= 512:
        return []
    want_crc = rd32(16)
    h = bytearray(hdr[:hsz])
    h[16:20] = b"\x00\x00\x00\x00"
    if crc32(bytes(h)) != want_crc:
        return []
    my_lba = rd64(24)
    elba = rd64(72)
    nent = rd32(80)
    esz = rd32(84)
    first_usable = rd64(40)
    last_usable = rd64(48)
    escrc = rd32(88)
    ebytes = nent * esz
    elba_sectors = (ebytes + 511) // 512
    elba_end = elba + elba_sectors
    if (my_lba != 1
            or not 128 <= esz <= 1024
            or esz & (esz - 1) != 0
            or nent == 0 or nent > 4096
            or ebytes > (1 << 19)
            or elba < 2
            or elba * 512 + ebytes > total
            or first_usable < 2
            or last_usable < first_usable
            or last_usable + 1 > total // 512
            or (elba <= last_usable and first_usable < elba_end)):
        return []
    entries = img[elba * 512:elba * 512 + ebytes]
    if len(entries) < ebytes or crc32(entries) != escrc:
        return []
    parts = [(0, 0, 0)] * 15
    for i in range(nent):
        e = entries[i * esz:(i + 1) * esz]
        if all(b == 0 for b in e[:16]):
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        if (last >= first and first >= first_usable
                and last <= last_usable and last + 1 <= total // 512):
            count = last - first + 1
            if _overlaps(parts, first, count):
                return []  # whole table rejected, like the kernel
            pidx = i + 1
            if pidx <= 15:
                ptype = struct.unpack_from("<I", e, 0)[0]
                parts[pidx - 1] = (first, count, ptype)
    return [p for p in parts if p[1] != 0]


def scan_disk(path: str):
    with open(path, "rb") as f:
        img = f.read()
    total = len(img)
    if total < 1024 * 1024:
        return []
    mbr = img[:512]
    if len(mbr) < 512 or mbr[510] != 0x55 or mbr[511] != 0xAA:
        return []
    if mbr[54:57] == b"FAT" or mbr[82:85] == b"FAT":
        return []
    gpt = any(mbr[446 + s * 16 + 4] == 0xEE for s in range(4))
    if gpt:
        return gpt_scan(img, total)
    parts = [(0, 0, 0)] * 15
    for slot in range(4):
        e = mbr[446 + slot * 16:446 + slot * 16 + 16]
        ptype = e[4]
        start, count = struct.unpack_from("<II", e, 8)
        if (ptype != 0 and start >= 1 and count != 0
                and (start + count) * 512 <= total
                and not _overlaps(parts, start, count)):
            parts[slot] = (start, count, ptype)
    return [p for p in parts if p[1] != 0]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: gpt_scan_check.py <disk.img>", file=sys.stderr)
        return 2
    parts = scan_disk(sys.argv[1])
    for i, (start, count, ptype) in enumerate(parts, 1):
        print(f"p{i} start={start} count={count} type=0x{ptype:08x}")
    return 0 if parts else 1


if __name__ == "__main__":
    sys.exit(main())
