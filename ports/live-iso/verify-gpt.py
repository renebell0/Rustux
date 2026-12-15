#!/usr/bin/env python3
"""verify-gpt.py — record → diff gate for the installer's GPT writer.

For each corpus case:
  1. run the C harness (the exact gpt_write() livemenu ships) and
     the independent Python reference (gpt_ref.py) over the same
     layout, and byte-compare the full images — the diff must be
     100% (any byte differs => FAIL);
  2. run the kernel-scan mirror (gpt_scan_check.py) over the C
     output and require exactly the ESP + root partitions the
     layout describes — the kernel's own acceptance predicate;
  3. for rejection cases, require BOTH sides to refuse, with the
     same verdict.

Also diffs gpt_fit_root() (C) against gpt_ref.fit_root() (Python)
over a sweep of disk/root sizes.

Usage: verify-gpt.py [--keep] — exits 0 only when every case passes.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(HERE, "gpt_harness")
REF = os.path.join(HERE, "gpt_ref.py")
SCAN = os.path.join(HERE, "gpt_scan_check.py")

# (total, esp_lba, esp_secs, root_lba, root_secs)
# The 256 MiB install disk is the real installer layout
# (ESP = 48 MiB hd.img at LBA 2048, root = rest, clamped by the
# backup GPT); the rest pin edges the writer must get right.
CASES = [
    (524288, 2048, 96256, 98304, 425951),   # real install disk, 256 MiB
    # (raw root 425984 clamped by gpt_fit_root: the last 33 sectors
    # are the backup GPT, so the root ends at last_usable 524254)
    (524288, 2048, 96256, 98304, 0),        # ESP only, no root
    (524288, 2048, 96256, 98304, 204800),   # user-capped 100 MiB root
    (68, 34, 1, 35, 0),                     # minimum disk, ESP only
    (69, 34, 1, 35, 1),                     # minimum disk + 1-sector root
    (2048, 34, 100, 134, 1881),             # 1 MiB disk, root to last usable
    (4096, 2048, 1024, 3072, 991),          # 2 MiB, root ends exactly at last usable
    (100000, 2048, 40960, 43008, 50000),    # odd sizes, user-capped root
    (131072, 2048, 61440, 63488, 65536),    # 64 MiB disk
    (1048576, 2048, 96256, 98304, 949696),  # 512 MiB disk
]

# (total, esp_lba, esp_secs, root_lba, root_secs) — both sides must refuse.
REJECT = [
    (67, 34, 1, 35, 0),            # total < 68: no usable sector
    (524288, 2048, 0, 98304, 100), # ESP of zero sectors
    (524288, 33, 100, 98304, 100), # ESP starts in the GPT area
    (524288, 2048, 96256, 98304, 425952),  # root runs into backup GPT
    (524288, 2048, 96256, 50000, 100),     # root overlaps ESP
    (524288, 2048, 96256, 98304, 0xFFFFFFFF),  # root end wraps u64 range check
    (100, 34, 70, 0, 0),           # ESP past last usable
    ((1 << 63) // 512 + 1, 2048, 100, 98304, 100),  # total*512 overflows off_t
]

# (total, root_lba, root_secs) -> expected clamp, checked both sides.
CLAMPS = [
    (524288, 98304, 425984, 425951),  # install disk: 33 backup sectors cut
    (524288, 98304, 100, 100),
    (524288, 98304, 425951, 425951),
    (100, 34, 100, 33),               # tiny disk: 100-34+1 usable, root at 34
    (68, 34, 10, 1),
    (67, 34, 10, 0),                  # too small for any usable sector
    (100, 200, 10, 0),                # root starts past last usable
    (100, 67, 10, 0),
]

ESP_TYPE = 0xC12A7328
LINUX_TYPE = 0x0FC63DAF


def files_equal(a, b):
    """Chunked byte compare (RAM-safe on 512 MiB sparse images)."""
    diffs = 0
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            ca, cb = fa.read(1 << 20), fb.read(1 << 20)
            if not ca and not cb:
                return diffs
            if len(ca) != len(cb):
                return -1
            diffs += sum(1 for x, y in zip(ca, cb) if x != y)


def run(cmd, expect=0):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if expect is not None and r.returncode != expect:
        raise AssertionError(
            f"{' '.join(cmd)} -> rc={r.returncode} (want {expect}): "
            f"{r.stdout}{r.stderr}")
    return r


def main() -> int:
    keep = "--keep" in sys.argv
    fails = 0
    tmp = tempfile.mkdtemp(prefix="gpt-gate-")
    try:
        for i, (total, esp_lba, esp_secs, root_lba, root_secs) in enumerate(CASES):
            c_img = os.path.join(tmp, f"c{i}.img")
            p_img = os.path.join(tmp, f"p{i}.img")
            run([HARNESS, "write", str(total), str(esp_lba),
                 str(esp_secs), str(root_lba), str(root_secs), c_img], 0)
            run([sys.executable, REF, p_img, str(total), str(esp_lba),
                 str(esp_secs), str(root_lba), str(root_secs)], 0)
            diffs = files_equal(c_img, p_img)
            if diffs != 0:
                print(f"case {i}: DIFF {diffs} bytes differ "
                      f"(total={total} esp={esp_lba}+{esp_secs} "
                      f"root={root_lba}+{root_secs})")
                fails += 1
                continue
            # The kernel skips disks < 1 MiB (main.rs disk loop), so
            # sub-1MiB layouts are diff-gated only, not scan-gated.
            if total * 512 < 1024 * 1024:
                print(f"case {i}: ok (diff only — kernel skips "
                      f"sub-1MiB disks)")
                continue
            r = run([sys.executable, SCAN, c_img], 0)
            want = [f"p1 start={esp_lba} count={esp_secs} "
                    f"type=0x{ESP_TYPE:08x}"]
            if root_secs > 0:
                want.append(f"p2 start={root_lba} count={root_secs} "
                            f"type=0x{LINUX_TYPE:08x}")
            got = [ln for ln in r.stdout.splitlines()]
            if got != want:
                print(f"case {i}: SCAN MISMATCH got={got} want={want}")
                fails += 1
            else:
                print(f"case {i}: ok (total={total}, "
                      f"esp={esp_lba}+{esp_secs}, root={root_lba}+{root_secs})")
        for i, case in enumerate(REJECT):
            total, esp_lba, esp_secs, root_lba, root_secs = case
            c_img = os.path.join(tmp, f"r{i}.img")
            rc = run([HARNESS, "write", str(total), str(esp_lba),
                      str(esp_secs), str(root_lba), str(root_secs),
                      c_img], None).returncode
            rp = run([sys.executable, REF, os.path.join(tmp, f"rp{i}.img"),
                      str(total), str(esp_lba), str(esp_secs),
                      str(root_lba), str(root_secs)], None).returncode
            if rc != 1 or rp != 1:
                print(f"reject {i}: verdict mismatch C={rc} ref={rp} "
                      f"(want 1/1) case={case}")
                fails += 1
            else:
                print(f"reject {i}: ok (both refuse) case={case}")
        sys.path.insert(0, HERE)
        import gpt_ref
        for i, (total, root_lba, root_secs, want) in enumerate(CLAMPS):
            r = run([HARNESS, "clamp", str(total), str(root_lba),
                     str(root_secs)], 0)
            got_c = int(r.stdout.strip())
            got_p = gpt_ref.fit_root(total, root_lba, root_secs)
            if got_c != want or got_p != want:
                print(f"clamp {i}: mismatch C={got_c} ref={got_p} "
                      f"want={want}")
                fails += 1
            else:
                print(f"clamp {i}: ok ({total},{root_lba},{root_secs}) "
                      f"-> {want}")
    finally:
        if not keep:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"verify-gpt: {fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
