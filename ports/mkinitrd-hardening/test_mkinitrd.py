#!/usr/bin/env python3
"""Unit tests for tools/mkinitrd.py (run-571 hardening).

Stdlib only. Run: python3 test_mkinitrd.py
Covers: valid builds still parse clean under the independent
reference parser, byte-identical output vs the pre-hardening
builder (checked in verify-all.sh over real payloads), and every
fail-closed rejection (duplicates, traversal, absolute names,
reserved names, bad modes, non-regular sources, oversize inputs,
gzip bombs, over-long link targets, suid stripping).
"""
import gzip
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import ref_parse  # noqa: E402


def load_mkinitrd():
    spec = importlib.util.spec_from_file_location(
        "mkinitrd", os.path.join(ROOT, "tools", "mkinitrd.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mk = load_mkinitrd()


class BuilderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mkinitrd-test-")
        self.a = os.path.join(self.tmp, "a.txt")
        with open(self.a, "wb") as f:
            f.write(b"hello")
        self.elf = os.path.join(self.tmp, "b.elf")
        with open(self.elf, "wb") as f:
            f.write(b"\x7fELFxxxx")
        os.chmod(self.elf, 0o755)
        self.priv = os.path.join(self.tmp, "c.txt")
        with open(self.priv, "wb") as f:
            f.write(b"secret")
        os.chmod(self.priv, 0o600)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self, *args):
        return mk.build(list(args))

    def assertRejects(self, *args):
        with self.assertRaises(mk.MkinitrdError):
            self.build(*args)

    def test_valid_build_parses_clean(self):
        out = self.build(self.a, "init", self.elf, "other",
                         "link:/bin/busybox", "bin/sh")
        val, _count = ref_parse.validate(out)
        self.assertEqual(val, "ok")
        walk = [n for n, _ in ref_parse.walk(out)]
        # The named entries come first, in order; the gspfw mirror
        # (.gitignore today) and rustux.manifest follow.
        self.assertEqual(walk[:3], [b"init", b"other", b"bin/sh"])
        self.assertEqual(walk[-1], b"rustux.manifest")
        # Manifest lists the regular members with zlib CRCs.
        man = ref_parse.find(out, b"rustux.manifest").decode()
        self.assertIn("init %08x" % (0x3610A686 & 0xFFFFFFFF), man)

    def test_deterministic(self):
        args = (self.a, "init", self.elf, "other")
        self.assertEqual(self.build(*args), self.build(*args))

    def test_duplicate_rejected(self):
        self.assertRejects(self.a, "x", self.elf, "x")

    def test_reserved_names_rejected(self):
        self.assertRejects(self.a, "rustux.manifest")
        self.assertRejects(self.a, "TRAILER!!!")

    def test_traversal_and_absolute_rejected(self):
        for bad in ("../evil", "a/../b", "/abs", "a//b", "a/./b", "a/",
                    "", "."):
            self.assertRejects(self.a, bad)

    def test_long_name_rejected(self):
        self.assertRejects(self.a, "n" * 4096)   # namesize 4097 > 4096
        out = self.build(self.a, "n" * 4095)     # namesize 4096: allowed
        self.assertEqual(ref_parse.validate(out)[0], "ok")

    def test_argc_rejected(self):
        self.assertRejects()
        self.assertRejects(self.a)
        self.assertRejects(self.a, "x", "orphan")

    def test_bad_modes_rejected(self):
        for bad in ("mode:4755:", "mode:7777:", "mode:10000:", "mode:abc:",
                    "mode::", "mode:8:"):
            self.assertRejects(bad + self.a, "x")
        # A 5000-digit mode must fail cleanly, not via int()'s
        # conversion limit traceback.
        self.assertRejects("mode:" + "7" * 5000 + ":" + self.a, "x")

    def test_entry_count_cap_reserves_manifest_slot(self):
        # Payloads + gspfw mirror + rustux.manifest = 4096 entries:
        # legal at exactly the bound, rejected one past it.
        gspfw = os.path.join(ROOT, "kernel", "user", "gspfw")
        gspfw_n = sum(len(fs) for _r, _d, fs in os.walk(gspfw))
        max_argv = 4095 - gspfw_n
        args = []
        for i in range(max_argv):
            args += [self.a, "f%d" % i]
        out = self.build(*args)
        self.assertEqual(ref_parse.validate(out)[0], "ok")
        args += [self.a, "f%d" % max_argv]
        self.assertRejects(*args)

    def test_forced_mode_kept(self):
        out = self.build("mode:0600:" + self.priv, "c.txt")
        name, _data, mode, _nxt, _t = ref_parse.parse_entry(out, 0)
        self.assertEqual(mode & 0o7777, 0o600)

    def test_suid_stripped_from_stat(self):
        os.chmod(self.a, 0o4755)
        out = self.build(self.a, "x")
        _n, _d, mode, _nx, _t = ref_parse.parse_entry(out, 0)
        self.assertEqual(mode & 0o7000, 0)
        self.assertEqual(mode & 0o777, 0o755)

    def test_git_faithful_modes(self):
        # run-624 semantics, preserved through the run-571 rebase:
        # checkout modes must not leak into the archive.
        os.chmod(self.a, 0o660)
        out = self.build(self.a, "x")
        _n, _d, mode, _nx, _t = ref_parse.parse_entry(out, 0)
        self.assertEqual(mode & 0o7777, 0o644)
        os.chmod(self.a, 0o600)
        out = self.build(self.a, "x")
        _n, _d, mode, _nx, _t = ref_parse.parse_entry(out, 0)
        self.assertEqual(mode & 0o7777, 0o644)
        os.chmod(self.a, 0o751)
        out = self.build(self.a, "x")
        _n, _d, mode, _nx, _t = ref_parse.parse_entry(out, 0)
        self.assertEqual(mode & 0o7777, 0o755)

    def test_missing_dir_fifo_rejected(self):
        self.assertRejects(os.path.join(self.tmp, "nope"), "x")
        self.assertRejects(self.tmp, "x")
        fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(fifo)
        self.assertRejects(fifo, "x")

    def test_oversize_sparse_file_fails_fast(self):
        big = os.path.join(self.tmp, "big.bin")
        with open(big, "wb") as f:
            f.truncate(0x1_0000_0000)  # 4 GiB sparse: must fail on
            # the size pre-check, not after a 4 GiB read.
        self.assertRejects(big, "big")

    def test_archive_size_cap_includes_manifest_and_trailer(self):
        archive = self.build(self.a, "payload")
        old = mk.MAX_ARCHIVE_SIZE
        try:
            mk.MAX_ARCHIVE_SIZE = len(archive)
            self.assertEqual(self.build(self.a, "payload"), archive)
            mk.MAX_ARCHIVE_SIZE = len(archive) - 1
            self.assertRejects(self.a, "payload")
        finally:
            mk.MAX_ARCHIVE_SIZE = old

    def test_gzip_bomb_capped(self):
        bomb = os.path.join(self.tmp, "bomb.gz")
        with gzip.open(bomb, "wb") as f:
            f.write(b"Z" * 100000)
        old = mk.MAX_FILE_SIZE
        try:
            mk.MAX_FILE_SIZE = 1000
            self.assertRejects(bomb, "bomb")
        finally:
            mk.MAX_FILE_SIZE = old
        # With the real cap the same file is fine.
        out = self.build(bomb, "bomb")
        self.assertEqual(ref_parse.validate(out)[0], "ok")

    def test_link_targets(self):
        # Absolute and ".." targets are legal (kernel re-roots /
        # clamps them); empty and >256-byte targets are not.
        self.build("link:/bin/busybox", "sh")
        self.build("link:../b.elf", "sh")
        self.assertRejects("link:", "sh")
        self.assertRejects("link:" + "x" * 257, "sh")
        self.build("link:" + "x" * 256, "sh")

    def test_gz_roundtrip(self):
        gz = os.path.join(self.tmp, "d.gz")
        with gzip.open(gz, "wb") as f:
            f.write(b"Z" * 100)
        out = self.build(gz, "d.bin")
        self.assertEqual(ref_parse.find(out, b"d.bin"), b"Z" * 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
