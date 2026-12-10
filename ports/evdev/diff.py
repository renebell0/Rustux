#!/usr/bin/env python3
"""record -> diff for ports/evdev: regenerate cases with the Python
model, replay them through the independent C reference, and require
byte-identical outputs. Exit 0 only on 100% agreement."""
import subprocess
import sys

HERE = __file__.rsplit("/", 1)[0]


def run(cmd):
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    if r.returncode != 0:
        print("FAILED:", " ".join(cmd))
        print(r.stdout)
        print(r.stderr, file=sys.stderr)
        sys.exit(1)
    return r.stdout


def main():
    print(run(["python3", "model.py"]).strip())
    run(["cc", "-O1", "-Wall", "-Wextra", "-o", "/tmp/ref_evdev",
         "ref_evdev.c"])
    with open(HERE + "/cases.txt") as f:
        cases = f.read()
    r = subprocess.run(["/tmp/ref_evdev"], cwd=HERE, input=cases,
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("ref_evdev exited", r.returncode)
        print(r.stderr, file=sys.stderr)
        sys.exit(1)
    with open(HERE + "/expected.txt") as f:
        expected = f.read()
    got = r.stdout
    exp_lines = expected.splitlines()
    got_lines = got.splitlines()
    n = max(len(exp_lines), len(got_lines))
    bad = 0
    for i in range(n):
        e = exp_lines[i] if i < len(exp_lines) else "<missing>"
        g = got_lines[i] if i < len(got_lines) else "<missing>"
        if e != g:
            bad += 1
            if bad <= 10:
                print("MISMATCH line %d:\n  model: %s\n  refC:  %s" % (i + 1, e, g))
    total = len(exp_lines)
    print("diff: %d/%d outputs identical" % (total - bad, total))
    if bad:
        print("diff FAILED: %d mismatches" % bad)
        sys.exit(1)
    print("diff PASSED")


if __name__ == "__main__":
    main()
