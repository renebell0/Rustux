#!/usr/bin/env python3
"""gpt_ref.py — independent reference for the installer's GPT layout.

Builds the same tables kernel/user/gptwrite.c writes, from the GPT
spec (UEFI 2.10 §5.3) and the project's own test-disk builder
(tools/mkgpt.py), in code that shares nothing with the C writer:
this is the "record" side of the record → diff gate. Usage:

    gpt_ref.py <out.img> <total> <esp_lba> <esp_secs> <root_lba> <root_secs>

Writes a `total`-sector image whose GPT regions (protective MBR,
primary + backup headers/entries) match gpt_write() byte for byte;
all other bytes are zero. root_secs == 0 omits the root entry.
Exits 1 on an out-of-contract layout (mirrors gpt_write's -1).
"""
import struct
import sys
import zlib

SECTOR = 512
ENTRIES = 128
ENTRY_SIZE = 128
ENTRIES_LBA = 2
FIRST_USABLE = 34
BACKUP_SECTORS = 33
MIN_TOTAL = 68

# Mixed-endian GUID bytes (same constants as gptwrite.c).
ESP_TYPE = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
LINUX_TYPE = bytes.fromhex("af3dc60f838447728e793d69d8477de4")
DISK_GUID = bytes.fromhex("33221100554477668899aabbccddeeff")
ESP_UNIQUE = bytes.fromhex("443322116655887799aabbccddeeff00")
ROOT_UNIQUE = bytes.fromhex("aaf03d4273a34b008b1e5c9e0a0f9c05")


def _name(s: str) -> bytes:
    b = s.encode("utf-16-le")
    return b + b"\x00" * (72 - len(b))


def _entry(type_guid, uniq, first, last, name):
    e = bytearray(ENTRY_SIZE)
    e[0:16] = type_guid
    e[16:32] = uniq
    struct.pack_into("<QQ", e, 32, first, last)
    struct.pack_into("<Q", e, 48, 0)
    e[56:128] = _name(name)
    return bytes(e)


def _header(my_lba, alt_lba, total, entries_lba, entries_crc):
    h = bytearray(SECTOR)
    h[0:8] = b"EFI PART"
    struct.pack_into("<I", h, 8, 0x10000)
    struct.pack_into("<I", h, 12, 92)
    struct.pack_into("<Q", h, 24, my_lba)
    struct.pack_into("<Q", h, 32, alt_lba)
    struct.pack_into("<Q", h, 40, FIRST_USABLE)
    struct.pack_into("<Q", h, 48, total - 34)
    h[56:72] = DISK_GUID
    struct.pack_into("<Q", h, 72, entries_lba)
    struct.pack_into("<I", h, 80, ENTRIES)
    struct.pack_into("<I", h, 84, ENTRY_SIZE)
    struct.pack_into("<I", h, 88, entries_crc)
    struct.pack_into("<I", h, 16, 0)
    struct.pack_into("<I", h, 16, zlib.crc32(bytes(h[:92])))
    return bytes(h)


def regions(total, esp_lba, esp_secs, root_lba, root_secs):
    """Return {byte_offset: bytes} for the five GPT regions, or raise
    ValueError (== C -1). The full image is zeros elsewhere."""
    if total < MIN_TOTAL or total > (1 << 63) // 512:
        raise ValueError("total out of range")
    last_usable = total - 34
    if esp_secs == 0 or esp_lba < FIRST_USABLE:
        raise ValueError("bad ESP range")
    esp_end = esp_lba + esp_secs
    if esp_end <= esp_lba or esp_end - 1 > last_usable:
        raise ValueError("ESP past last_usable")
    root_end = 0
    if root_secs > 0:
        if root_lba < esp_end:
            raise ValueError("root overlaps ESP")
        root_end = root_lba + root_secs
        if root_end <= root_lba or root_end - 1 > last_usable:
            raise ValueError("root past last_usable")

    entries = bytearray(ENTRIES * ENTRY_SIZE)
    entries[0:128] = _entry(ESP_TYPE, ESP_UNIQUE, esp_lba, esp_end - 1,
                            "EFI System")
    if root_secs > 0:
        entries[128:256] = _entry(LINUX_TYPE, ROOT_UNIQUE, root_lba,
                                  root_end - 1, "Rustux root")
    entries_crc = zlib.crc32(bytes(entries))

    hdr = _header(1, total - 1, total, ENTRIES_LBA, entries_crc)
    bhdr = _header(total - 1, 1, total, total - BACKUP_SECTORS,
                   entries_crc)

    mbr = bytearray(SECTOR)
    mbr[446 + 4] = 0xEE
    struct.pack_into("<II", mbr, 446 + 8, 1,
                     min(total - 1, 0xFFFFFFFF))
    mbr[510] = 0x55
    mbr[511] = 0xAA

    return {
        0: bytes(mbr),
        SECTOR: hdr,
        2 * SECTOR: bytes(entries),
        (total - BACKUP_SECTORS) * SECTOR: bytes(entries),
        (total - 1) * SECTOR: bhdr,
    }


def build(total, esp_lba, esp_secs, root_lba, root_secs):
    """Return the full image bytes (small disks only)."""
    img = bytearray(total * SECTOR)
    for off, data in regions(total, esp_lba, esp_secs,
                             root_lba, root_secs).items():
        img[off:off + len(data)] = data
    return bytes(img)


def fit_root(total, root_lba, root_secs):
    if total < 35 or root_secs == 0:
        return 0
    last_usable = total - 34
    if root_lba > last_usable:
        return 0
    return min(root_secs, last_usable - root_lba + 1)


def main() -> int:
    if len(sys.argv) != 7:
        print("usage: gpt_ref.py <out> <total> <esp_lba> <esp_secs>"
              " <root_lba> <root_secs>", file=sys.stderr)
        return 2
    out = sys.argv[1]
    total, esp_lba, esp_secs, root_lba, root_secs = (
        int(a) for a in sys.argv[2:])
    try:
        regs = regions(total, esp_lba, esp_secs, root_lba, root_secs)
    except ValueError as e:
        print(f"gpt_ref: rejected: {e}", file=sys.stderr)
        return 1
    # Sparse write: only the five GPT regions touch the disk.
    with open(out, "wb") as f:
        for off in sorted(regs):
            f.seek(off)
            f.write(regs[off])
        f.truncate(total * SECTOR)
    return 0


if __name__ == "__main__":
    sys.exit(main())
