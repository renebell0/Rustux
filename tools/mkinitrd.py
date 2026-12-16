#!/usr/bin/env python3
# Emit a newc ("070701") cpio archive to stdout.
# Usage: mkinitrd.py <file> <arcname> [<file> <arcname> ...]
# Format per entry: 110-byte ascii-hex header, NUL-terminated name,
# 4-align, data, 4-align; a TRAILER!!! record ends the archive.
#
# Hardening (run-571, rung mkinitrd-hardening): the builder used to
# trust every argument and every input file — an odd argument count
# silently dropped the last pair, a duplicate arcname shadowed the
# first member (the kernel's cpio::find is first-wins, the boot spawn
# loop would queue both), a ".." or absolute arcname sailed through
# to an archive the kernel reader then rejects wholesale (one bad
# name truncates the whole walk — the boot falls back to the embedded
# hello with no error), a >4 GiB file wrapped the 8-hex-digit filesize
# field and corrupted the archive layout, and a .gz source
# decompressed unbounded (decompression bomb, CWE-400). All of that
# now fails the build loudly, before a byte is emitted:
#   * even argument count, >= 1 pair; usage error otherwise
#   * arcnames: non-empty, relative, no "." / ".." / empty segments,
#     no NUL, namesize (incl. NUL) <= 4096 — the kernel reader's
#     MAX_NAME; duplicates rejected (incl. vs the gspfw mirror and
#     the reserved rustux.manifest / TRAILER!!! names)
#   * sources must be regular files (a FIFO would block open()
#     forever; a directory raised a bare traceback); symlinks are
#     followed for argv sources (the host ld.so/libc payloads ARE
#     symlinks) but the target must resolve to a regular file;
#     gspfw entries must not be symlinks at all (a link there could
#     smuggle an arbitrary host file into the archive)
#   * per-file size <= 0xffffffff (the cpio filesize field) and the
#     whole archive <= 256 MiB — the kernel load_initrd MAX_INITRD,
#     so a built archive can never be one the loader refuses
#   * .gz sources decompress with a hard cap, same per-file limit
#   * recorded modes strip setuid/setgid/sticky (0o7000): every
#     initrd task runs as uid 0, so those bits are dead weight with
#     a live escalation primitive attached if the archive is ever
#     unpacked as a rootfs (CVE-2019-14866 class — the builder
#     validates the metadata it records); an explicit mode: with
#     those bits is a hard error, not a silent strip
#   * symlink (link:) targets: non-empty, no NUL, <= 256 bytes — the
#     kernel resolver's tgt buffer (user.rs); a longer target would
#     be silently truncated to 256 bytes and could resolve to a
#     DIFFERENT path. Absolute targets are the norm here (86
#     link:/bin/... records in the Makefile) and are safe by
#     construction: the resolver re-roots them at the jail and
#     canon() clamps ".." at the floor, so ".." cannot escape
#     (CVE-2023-7216 / CVE-2026-66484 class — checked, not assumed)
#   * gspfw walk is fully sorted (dirs as well as files) so the
#     archive byte order is reproducible across machines
#   * every failure is "mkinitrd: error: ..." on stderr with exit 1,
#     never a bare traceback; output is byte-identical to the
#     pre-hardening builder (with run-624 git-faithful modes) for
#     every input it accepted legitimately
import gzip
import os
import stat
import sys
import zlib

# Kernel-side bounds these mirror (kernel/src/cpio.rs, main.rs):
# MAX_ENTRIES / MAX_NAME in cpio.rs, MAX_INITRD in load_initrd.
MAX_ENTRIES = 4096
MAX_NAME = 4096  # namesize including the NUL terminator
MAX_FILE_SIZE = 0xFFFF_FFFF  # cpio filesize field: 8 hex digits
MAX_ARCHIVE_SIZE = 256 << 20  # kernel load_initrd MAX_INITRD
# Reserved member names — a payload claiming one would shadow the
# manifest or terminate the archive early.
RESERVED_NAMES = (b"rustux.manifest", b"TRAILER!!!")
# Kernel symlink-target buffer (user.rs resolver): longer targets
# are silently truncated to 256 bytes.
MAX_LINK_TARGET = 256
# setuid/setgid/sticky: never recorded in an initrd member mode.
SPECIAL_BITS = 0o7000


class MkinitrdError(Exception):
    """A build input that fails closed, with a message fit to print."""


def _fail(msg):
    raise MkinitrdError(msg)


def check_arcname(arc, what="arcname"):
    """Validate an archive member name (bytes) against the kernel
    reader's contract. Anything the reader would reject — or that
    could escape the archive root — fails the build here instead."""
    if not arc:
        _fail("%s: empty name" % what)
    if arc.startswith(b"/"):
        _fail("%s %r: absolute path" % (what, arc))
    if b"\0" in arc:
        _fail("%s %r: embedded NUL" % (what, arc))
    if len(arc) + 1 > MAX_NAME:
        _fail("%s %r: namesize %d exceeds kernel MAX_NAME %d"
              % (what, arc, len(arc) + 1, MAX_NAME))
    for seg in arc.split(b"/"):
        if seg in (b"", b".", b".."):
            _fail("%s %r: empty, '.' or '..' path segment" % (what, arc))


def check_link_target(target):
    """Validate a link: target. Absolute targets are the Makefile
    norm (link:/bin/busybox) and relative ".." is safe — the kernel
    resolver re-roots absolutes at the jail and canon() clamps ".."
    at the floor. What is NOT safe is an empty target (the resolver
    treats tl==0 as "not a link") or one over the 256-byte tgt
    buffer (silently truncated — could resolve elsewhere)."""
    if not target:
        _fail("symlink target: empty")
    if b"\0" in target:
        _fail("symlink target %r: embedded NUL" % target)
    if len(target) > MAX_LINK_TARGET:
        _fail("symlink target %r: length %d exceeds kernel 256-byte "
              "target buffer (would be silently truncated)"
              % (target, len(target)))


def parse_forced_mode(text):
    """Parse a mode:NNNN: prefix. Octal digits only, 0..=0o7777, and
    setuid/setgid/sticky bits are a hard error (see header)."""
    if not text or any(c not in "01234567" for c in text):
        _fail("mode:%s: not an octal mode" % text)
    if len(text) > 4:
        # Also guards int()'s 4300-digit conversion limit: any
        # 5+-digit octal mode is out of range anyway.
        _fail("mode:%s: out of range (max 07777)" % text)
    bits = int(text, 8)
    if bits > 0o7777:
        _fail("mode:%s: out of range (max 07777)" % text)
    if bits & SPECIAL_BITS:
        _fail("mode:%s: setuid/setgid/sticky bits are never recorded "
              "in an initrd member" % text)
    return bits


def load(path, cap=None):
    """Read a payload source. Regular files only, size pre-checked
    before a byte is read (a sparse 4 GiB file fails in
    microseconds, not after a 4 GiB read)."""
    if cap is None:
        cap = MAX_FILE_SIZE
    try:
        st = os.stat(path)
    except OSError as e:
        _fail("cannot stat %s: %s" % (path, e.strerror or e))
    if not stat.S_ISREG(st.st_mode):
        _fail("%s: not a regular file" % path)
    if st.st_size > cap:
        _fail("%s: size %d exceeds cap %d" % (path, st.st_size, cap))
    if path.endswith(".gz"):
        return load_gz(path, cap)
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        _fail("cannot read %s: %s" % (path, e.strerror or e))
    if len(data) > cap:
        # The file grew between stat and read — fail rather than
        # emit an over-cap member.
        _fail("%s: size %d exceeds cap %d" % (path, len(data), cap))
    return data


def load_gz(path, cap=None):
    """Decompress a .gz source with a hard cap — read cap+1 bytes so
    a decompression bomb is caught after cap+1 bytes, not after
    exhausting RAM (CWE-400)."""
    if cap is None:
        cap = MAX_FILE_SIZE
    try:
        with gzip.open(path, "rb") as f:
            data = bytearray()
            while len(data) <= cap:
                chunk = f.read(min(64 * 1024, cap + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
    except (OSError, EOFError, zlib.error) as e:
        _fail("cannot decompress %s: %s" % (path, e))
    if len(data) > cap:
        _fail("%s: decompressed size exceeds cap %d" % (path, cap))
    return bytes(data)


def entry(name, data, ino, mode=0o100644):
    """One newc entry. `name` is bytes (already validated)."""
    hdr = b"070701" + b"".join(b"%08x" % v for v in [
        ino, mode, 0, 0, 1, 0, len(data), 0, 1, 0, 0, len(name) + 1, 0])
    out = hdr + name + b"\0"
    out += b"\0" * ((4 - len(out) % 4) % 4)
    out += data + b"\0" * ((4 - len(data) % 4) % 4)
    return out


def build(argv):
    """Build the archive from argv pairs. Returns the archive bytes.
    Raises MkinitrdError on any invalid input; emits nothing partial."""
    if len(argv) < 2 or len(argv) % 2 != 0:
        _fail("usage: mkinitrd.py <file> <arcname> [<file> <arcname> ...] "
              "(got %d arguments)" % len(argv))
    out = b""
    ino = 1
    manifest = []
    seen = set()

    def add(name, data, mode, in_manifest=True):
        nonlocal out, ino
        # Payloads are capped at MAX_ENTRIES - 1: rustux.manifest
        # itself is a regular entry, so 4096 payloads + manifest
        # would be 4097 entries and fail the kernel's validate().
        if len(seen) >= MAX_ENTRIES - 1:
            _fail("entry count exceeds kernel MAX_ENTRIES %d (one slot "
                  "is reserved for rustux.manifest)" % MAX_ENTRIES)
        if name in seen:
            _fail("duplicate arcname %r" % name)
        if name in RESERVED_NAMES:
            _fail("arcname %r is reserved" % name)
        seen.add(name)
        out += entry(name, data, ino, mode)
        ino += 1
        if len(out) > MAX_ARCHIVE_SIZE:
            _fail("archive size exceeds kernel MAX_INITRD %d bytes"
                  % MAX_ARCHIVE_SIZE)
        # Symlinks are NOT manifest members: livemenu's verify_payload
        # opens each listed path and CRCs its BYTES — opening a link
        # reads the target's bytes, whose CRC can never equal the CRC
        # of the link text. Listing links would fail every install.
        if in_manifest:
            manifest.append("%s %08x\n"
                            % (os.fsdecode(name), zlib.crc32(data)))

    for path, arc in zip(argv[0::2], argv[1::2]):
        arc_b = os.fsencode(arc)
        check_arcname(arc_b)
        # A "link:<target>" source emits a symlink entry — multicall
        # binaries (busybox) get their applet names without duplicating
        # the binary per alias.
        if path.startswith("link:"):
            target = os.fsencode(path[5:])
            check_link_target(target)
            add(arc_b, target, 0o120777, in_manifest=False)
            continue
        # A "mode:NNNN:path" source overrides the recorded perm bits —
        # checked-out trees only carry the exec bit, so restrictive-mode
        # fixtures (0600 private-key class) need the forcing form.
        force_mode = None
        if path.startswith("mode:"):
            _, bits, path = path.split(":", 2)
            force_mode = parse_forced_mode(bits)
        data = load(path)
        # Record git-faithful perm bits, not the host checkout's
        # (run-624, kept through the run-571 rebase): git only stores
        # 100644/100755, so base mode is 0644 and the exec bit
        # survives only when the host file carries one or the payload
        # is ELF. A restrictive checkout mode (0660) must not leak
        # into the archive as 0640. An explicit mode:NNNN: override
        # still wins; setuid/setgid/sticky are never recorded
        # (run-571: dead bits on a uid-0 initrd, and git cannot
        # reproduce them from a fresh clone either).
        if force_mode is not None:
            mode = force_mode
        else:
            mode = 0o644
            if os.stat(path).st_mode & 0o111:
                mode |= 0o111
        if data[:4] == b"\x7fELF":
            mode |= 0o111
        add(arc_b, data, 0o100000 | mode)

    # GSP firmware drop-in mirror: anything under kernel/user/gspfw/ is
    # included at its path relative to that root — hardware-day firmware
    # integration is "fetch-gsp-fw.py --out kernel/user/gspfw/nvidia/<ver>,
    # rename to the canonical blob name, make". Absent directory = zero cost,
    # zero behavior change; blobs are gitignored, never committed.
    # Entries must not be symlinks (a link could smuggle an arbitrary
    # host file into the archive) and go through the same name/size/
    # duplicate checks as argv payloads; dirs are sorted too, so the
    # archive order is reproducible across machines.
    gspfw_root = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "..", "kernel", "user", "gspfw")
    if os.path.isdir(gspfw_root):
        for root, dirs, files in os.walk(gspfw_root):
            dirs.sort()
            for fn in sorted(files):
                full = os.path.join(root, fn)
                if os.path.islink(full):
                    _fail("gspfw entry %s: symlinks are not allowed" % full)
                rel = os.path.relpath(full, gspfw_root)
                rel_b = os.fsencode(rel)
                check_arcname(rel_b, "gspfw entry")
                data = load(full)
                add(rel_b, data, 0o100644)

    # rustux.manifest: "name crc32" per regular member — the installer
    # re-reads every member and refuses to write a disk built from a
    # corrupted initrd (a dropped firmware read once left a 70KiB zero
    # hole inside libapt-pkg.so mid-archive).
    out += entry(b"rustux.manifest", "".join(manifest).encode(), ino)
    ino += 1
    if len(out) > MAX_ARCHIVE_SIZE:
        _fail("archive size exceeds kernel MAX_INITRD %d bytes"
              % MAX_ARCHIVE_SIZE)
    out += entry(b"TRAILER!!!", b"", ino)
    if len(out) > MAX_ARCHIVE_SIZE:
        _fail("archive size exceeds kernel MAX_INITRD %d bytes"
              % MAX_ARCHIVE_SIZE)
    return out


def main(argv):
    try:
        archive = build(argv)
    except MkinitrdError as e:
        print("mkinitrd: error: %s" % e, file=sys.stderr)
        return 1
    try:
        sys.stdout.buffer.write(archive)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        # Silence the interpreter's own flush-at-shutdown complaint.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 1
    except OSError as e:
        print("mkinitrd: error: cannot write archive: %s"
              % (e.strerror or e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
