#!/usr/bin/env python3
"""Byte-exact diff: Python reference frames vs the Rust builder.

Builds host_harness.rs (which includes the real kernel/src/net.rs)
with the host rustc, runs both sides over the same case matrix, and
compares every frame byte-for-byte. Exit 0 only when all cases match.

Run from this directory: python3 diff.py
Requires: rustc on PATH (the harness is host-only, no kernel build).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    subprocess.run([sys.executable, os.path.join(HERE, "ref_tcp6.py")],
                   check=True)
    with open(os.path.join(HERE, "cases.json")) as f:
        ref = {c["case"]: c for c in json.load(f)}
    exe = os.path.join(HERE, "host_harness")
    subprocess.run(["rustc", "-O", "--edition", "2021",
                    os.path.join(HERE, "host_harness.rs"),
                    "-o", exe], check=True)
    out = subprocess.run([exe], check=True, capture_output=True,
                         text=True).stdout
    got = {}
    for line in out.strip().splitlines():
        c = json.loads(line)
        got[c["case"]] = c
    fails = 0
    for name in sorted(set(ref) | set(got)):
        r, g = ref.get(name), got.get(name)
        if r is None or g is None:
            print(f"FAIL {name}: missing on one side")
            fails += 1
        elif r["frame"] != g["frame"] or r["len"] != g["len"]:
            print(f"FAIL {name}: ref len={r['len']} got len={g['len']}")
            fails += 1
        else:
            print(f"PASS {name} ({r['len']}B)")
    print(f"tcp6 wire diff: {len(ref) - fails}/{len(ref)} cases match")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
