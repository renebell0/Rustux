#!/usr/bin/env python3
"""Record step (run-593): run the C reference over cases.txt and
store the expected decision lines in cases.expected."""
import subprocess
import sys

subprocess.run(
    ["gcc", "-O2", "-Wall", "-Wextra", "-o", "ref_mig", "ref_mig.c"],
    check=True,
)
with open("cases.txt") as inp, open("cases.expected", "w") as out:
    subprocess.run(["./ref_mig"], stdin=inp, stdout=out, check=True)
n = sum(1 for _ in open("cases.expected"))
print(f"record: {n} cases")
sys.exit(0 if n > 0 else 1)
