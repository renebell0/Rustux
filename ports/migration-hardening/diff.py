#!/usr/bin/env python3
"""Diff step (run-593): run the Rust harness (the real klib module)
over cases.txt and require byte-identical output to cases.expected
(recorded from the independent C reference). Exit 1 on any drift."""
import subprocess
import sys

subprocess.run(
    ["rustc", "-O", "--edition", "2021", "harness.rs", "-o", "harness"],
    check=True,
)
with open("cases.txt") as inp:
    got = subprocess.run(
        ["./harness"], stdin=inp, capture_output=True, text=True, check=True
    ).stdout
with open("cases.expected") as f:
    expected = f.read()
if got == expected:
    n = len(expected.splitlines())
    print(f"diff: {n}/{n} cases identical")
    sys.exit(0)
g_lines = got.splitlines()
e_lines = expected.splitlines()
bad = sum(1 for g, e in zip(g_lines, e_lines) if g != e)
print(f"diff: MISMATCH {bad} of {len(e_lines)} cases")
for i, (g, e) in enumerate(zip(g_lines, e_lines)):
    if g != e:
        print(f"  line {i}: expected {e!r} got {g!r}")
        if bad > 10:
            break
sys.exit(1)
