#!/usr/bin/env python3
"""verify-iso.py — gate for tools/iso-verify.py.

Builds every mkiso_corpus case, runs iso-verify.py over it, and
requires the expected verdict: valid and mbr-only pass (mbr-only
with a WARN, no FAIL), every corruption fails. Exits 0 only when
all cases match.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "..", "tools", "iso-verify.py")
BUILDER = os.path.join(HERE, "mkiso_corpus.py")

# case -> expected iso-verify exit code
EXPECT = {
    "valid": 0,
    "bad-checksum": 1,
    "not-bootable": 1,
    "uefi-rba-wrong": 1,
    "missing-esp": 1,
    "mbr-only": 0,
    "gpt-bad-crc": 1,
    "biosboot-mismatch": 1,
    "truncated": 1,
    "uefi-count0": 0,  # xorriso writes 0 for ESPs over 32 MiB
}


def main() -> int:
    fails = 0
    tmp = tempfile.mkdtemp(prefix="iso-gate-")
    for case, want in EXPECT.items():
        img = os.path.join(tmp, f"{case}.iso")
        subprocess.run([sys.executable, BUILDER, case, img],
                       check=True, capture_output=True)
        r = subprocess.run([sys.executable, TOOL, img],
                           capture_output=True, text=True)
        ok = r.returncode == want
        print(f"{case}: rc={r.returncode} want={want} "
              f"{'ok' if ok else 'MISMATCH'}")
        if not ok:
            print(r.stdout)
            print(r.stderr)
            fails += 1
        elif want == 0:
            # The passing cases must actually exercise the checks.
            need = ["UEFI entry loads ESP.IMG",
                    "BIOS entry loads BIOSBOOT.IMG",
                    "boot catalog validation entry checksum ok"]
            for line in need:
                if line not in r.stdout:
                    print(f"{case}: missing expected check: {line}")
                    fails += 1
    print(f"verify-iso: {fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
