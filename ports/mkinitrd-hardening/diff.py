#!/usr/bin/env python3
"""Diff: run the Rust host harness over the corpus and compare every
verdict with record.json (the reference parser's expectations).
Exit 0 only on 100% agreement — any divergence is a bug in the Rust
reader or in the reference, and the spec decides which.

Usage: diff.py [harness-binary] — defaults to
hosttest/target/debug/mkinitrd-hosttest (build it first; see
verify-all.sh, which takes the build lock before compiling).
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LINE = re.compile(
    r"^(?P<path>\S+) validate=(?P<validate>\S+) walk_n=(?P<walk_n>\d+) "
    r"walk=(?P<walk>.*?) find_init=(?P<find_init>\S+) "
    r"find_other=(?P<find_other>\S+) find_zz=(?P<find_zz>\S+)$")


def main():
    harness = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        HERE, "hosttest", "target", "debug", "mkinitrd-hosttest")
    corpus = os.path.join(HERE, "corpus")
    with open(os.path.join(HERE, "record.json")) as f:
        record = json.load(f)
    files = sorted(os.path.join(corpus, n) for n in record)
    proc = subprocess.run([harness] + files, capture_output=True, text=True)
    if proc.returncode != 0:
        print("harness failed rc=%d\n%s" % (proc.returncode, proc.stderr))
        return 1
    got = {}
    for line in proc.stdout.splitlines():
        m = LINE.match(line)
        if not m:
            print("unparsable harness line: %r" % line)
            return 1
        got[os.path.basename(m.group("path"))] = {
            "validate": m.group("validate"),
            "walk_n": int(m.group("walk_n")),
            "walk": m.group("walk"),
            "find_init": m.group("find_init"),
            "find_other": m.group("find_other"),
            "find_zz": m.group("find_zz"),
        }
    bad = 0
    for name in sorted(record):
        exp, act = record[name], got.get(name)
        if act is None:
            print("MISSING %s" % name)
            bad += 1
            continue
        for key in ("validate", "walk_n", "walk",
                    "find_init", "find_other", "find_zz"):
            if exp[key] != act[key]:
                print("DIFF %s %s: expected %r, rust %r"
                      % (name, key, exp[key], act[key]))
                bad += 1
    total = len(record)
    print("diff: %d/%d cases agree" % (total - bad, total))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
