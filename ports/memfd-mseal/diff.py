#!/usr/bin/env python3
"""diff.py — replay cases.txt through oracle.c (upstream) and port.rs
(Rustux) and require byte-identical output, also matching the
committed record expected.txt. Prints the case counts; exit 0 only
on a full match."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TMP = Path("/tmp/memfd-mseal-diff")
TMP.mkdir(exist_ok=True)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    cases = HERE / "cases.txt"
    if not cases.exists():
        run([sys.executable, str(HERE / "gen_cases.py")], cwd=HERE, check=True)
    r = run(["gcc", "-O2", "-w", "-o", str(TMP / "oracle"), str(HERE / "oracle.c")])
    if r.returncode != 0:
        print("oracle build FAILED\n" + r.stderr)
        return 1
    r = run(["rustc", "-O", "--edition", "2021", "-o", str(TMP / "port"),
             str(HERE / "port.rs")])
    if r.returncode != 0:
        print("port build FAILED\n" + r.stderr)
        return 1
    out_c = run([str(TMP / "oracle"), str(cases)]).stdout
    out_rs = run([str(TMP / "port"), str(cases)]).stdout
    expected = (HERE / "expected.txt").read_text() if (HERE / "expected.txt").exists() else None
    lc, lr = out_c.splitlines(), out_rs.splitlines()
    print(f"cases: {len(lc)} oracle, {len(lr)} port")
    if lc != lr:
        bad = [(a, b) for a, b in zip(lc, lr) if a != b]
        print(f"DIFF oracle-vs-port: {len(bad)} mismatches")
        for a, b in bad[:10]:
            print(f"  oracle: {a}\n  port:   {b}")
        return 1
    if expected is not None and out_c != expected:
        print("DIFF vs expected.txt (record stale?)")
        return 1
    print(f"diff: {len(lc)}/{len(lc)} cases match (oracle == port == record)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
