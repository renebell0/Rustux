#!/usr/bin/env python3
"""Independent reference parser for newc ("070701"/"070702") cpio.

Written from the format spec (110-byte header: 6 magic + 13 fields
of 8 ASCII-hex digits; NUL-terminated name; 4-byte alignment; the
TRAILER!!! record ends the archive) — NOT from kernel/src/cpio.rs.
It mirrors the reader's contract on purpose (same check order, same
error taxonomy) so record.py/diff.py can prove the Rust code agrees
with the spec on every corpus case; any divergence is a bug in one
of the two, and the spec decides which.

Error taxonomy (strings match the Rust CpioError Debug format):
  Truncated(off) BadMagic(off) BadHex(off) BadNamesize(off)
  MissingNul(off) InteriorNul(off) DotDot(off) EmptyName(off)
  AbsoluteName(off) BadCheck(off) MissingTrailer TooManyEntries

Lookup semantics mirror the kernel's forgiving walk: first-wins
find(), stop at the first defect, at most MAX_ENTRIES records.
"""
import zlib

MAX_ENTRIES = 4096
MAX_NAME = 4096
HDR_LEN = 110


class CpioErr(Exception):
    def __init__(self, kind, off=None):
        self.kind = kind
        self.off = off
        super().__init__(str(self))

    def __str__(self):
        return "%s(%d)" % (self.kind, self.off) if self.off is not None else self.kind


def _align4(n):
    return (n + 3) & ~3


def _hex8(field, off):
    if len(field) != 8:
        raise CpioErr("BadHex", off)
    try:
        return int(field.decode("ascii"), 16)
    except (ValueError, UnicodeDecodeError):
        raise CpioErr("BadHex", off)


def parse_entry(img, off):
    """Return (name, data, mode, next_off, is_trailer) or raise."""
    hdr = img[off:off + HDR_LEN]
    if len(hdr) < HDR_LEN:
        raise CpioErr("Truncated", off)
    magic = hdr[0:6]
    if magic == b"070702":
        checked = True
    elif magic == b"070701":
        checked = False
    else:
        raise CpioErr("BadMagic", off)
    # Field order matters: the first bad field in this order wins.
    mode = _hex8(hdr[14:22], off)
    _hex8(hdr[22:30], off)  # uid
    _hex8(hdr[30:38], off)  # gid
    filesize = _hex8(hdr[54:62], off)
    namesize = _hex8(hdr[94:102], off)
    if namesize == 0 or namesize > MAX_NAME:
        raise CpioErr("BadNamesize", off)
    name = img[off + HDR_LEN:off + HDR_LEN + namesize]
    if len(name) < namesize:
        raise CpioErr("Truncated", off)
    if name[namesize - 1] != 0:
        raise CpioErr("MissingNul", off)
    name = name[:namesize - 1]
    if len(name) == 0:
        raise CpioErr("EmptyName", off)
    if name[:1] == b"/":
        raise CpioErr("AbsoluteName", off)
    trailer = name == b"TRAILER!!!"
    if b"\0" in name:
        raise CpioErr("InteriorNul", off)
    if not trailer and b".." in name.split(b"/"):
        raise CpioErr("DotDot", off)
    data_off = off + _align4(HDR_LEN + namesize)
    data = img[data_off:data_off + filesize]
    if len(data) < filesize:
        raise CpioErr("Truncated", off)
    if checked:
        check = _hex8(hdr[102:110], off)
        if zlib.crc32(data) & 0xFFFFFFFF != check:
            raise CpioErr("BadCheck", off)
    return name, data, mode, data_off + _align4(filesize), trailer


def validate(img):
    """Strict verdict: ('ok', count) or ('err', 'Kind[(off)]')."""
    off, count = 0, 0
    while True:
        if off >= len(img):
            return ("err", "MissingTrailer")
        try:
            _name, _data, _mode, nxt, trailer = parse_entry(img, off)
        except CpioErr as e:
            return ("err", str(e))
        off = nxt
        if trailer:
            return ("ok", count)
        count += 1
        if count > MAX_ENTRIES:
            return ("err", "TooManyEntries")


def walk(img):
    """Forgiving walk: [(name, data)] until trailer, defect, or bound."""
    out, off, steps = [], 0, 0
    while steps < MAX_ENTRIES:
        steps += 1
        try:
            name, data, _mode, nxt, trailer = parse_entry(img, off)
        except CpioErr:
            break
        off = nxt
        if trailer:
            break
        out.append((name, data))
    return out


def find(img, want):
    for name, data in walk(img):
        if name == want:
            return data
    return None


def verdicts(img):
    """Everything diff.py compares, in one dict."""
    val = validate(img)
    w = walk(img)
    return {
        "validate": "%s:%s" % (val[0], val[1]) if val[0] == "ok" else "err:%s" % val[1],
        "walk_n": len(w),
        "walk": ",".join("%s:%d" % (n.decode("utf-8", "replace"), len(d)) for n, d in w),
        "find_init": ("Some(%d)" % len(find(img, b"init"))
                      if find(img, b"init") is not None else "None"),
        "find_other": ("Some(%d)" % len(find(img, b"other"))
                       if find(img, b"other") is not None else "None"),
        "find_zz": ("Some(%d)" % len(find(img, b"zz-last"))
                   if find(img, b"zz-last") is not None else "None"),
    }
