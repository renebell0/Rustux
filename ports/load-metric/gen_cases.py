#!/usr/bin/env python3
"""Deterministic case generator for the run-584 load metric port.
Seeded PRNG, no wall-clock or environment input. Writes cases.txt
next to this script. Case shapes (see loadavg_ref.c):
  AVG steps active a0 a1 a2 | PART fixed | IMB ncpu l0..l8 |
  MIG idle running count m0 s0 ..."""
import random
import sys

rng = random.Random(584)
out = []

# Fixed edges first: zero/one steps, convergence cap, empty/full load.
for steps, active in [(0, 0), (0, 4), (1, 0), (1, 1), (12, 4), (12, 0),
                      (1800, 224), (1801, 2), (100000, 2), (500, 9)]:
    out.append(f"AVG {steps} {active} 0 0 0")
    out.append(f"AVG {steps} {active} 8192 8192 8192")
for v in [0, 1, 1884, 2047, 2048, 3072, 4096, 123456]:
    out.append(f"PART {v}")
# Imbalance edges: single cpu, equal, 17% margin boundaries
# (9584 vs 8192 just under, 9585 just over — the delta rule needs
# a gap of at least one task, so the boundary sits at 8 tasks),
# 5v4 (25% skew, fires at the 117% margin), 3v0 (fire).
out.append("IMB 1 3072 0 0 0 0 0 0 0 0")
out.append("IMB 4 2048 2048 2048 2048 0 0 0 0 0")
out.append("IMB 4 9584 8192 8192 8192 0 0 0 0 0")
out.append("IMB 4 9585 8192 8192 8192 0 0 0 0 0")
out.append("IMB 4 5120 4096 0 0 0 0 0 0 0")
out.append("IMB 4 3072 0 0 0 0 0 0 0 0")
out.append("IMB 9 9216 8192 8192 8192 8192 8192 8192 8192 8192")
out.append("MIG 1 -1 3 1 10 3 11 3 12")
out.append("MIG 1 10 3 1 10 3 11 3 12")
out.append("MIG 2 -1 3 1 10 3 11 3 12")

for _ in range(120):
    steps = rng.choice([0, 1, 2, 5, 12, 60, 300, 1799, 1800, 1801, 5000])
    active = rng.choice([0, 1, 2, 3, 4, 9, 32, 224])
    a = [rng.randrange(0, 300000) for _ in range(3)]
    out.append(f"AVG {steps} {active} {a[0]} {a[1]} {a[2]}")
for _ in range(120):
    ncpu = rng.choice([1, 2, 3, 4, 9])
    loads = [rng.choice([0, 1024, 2048, 3072, 4096, 5120, 9216])
             for _ in range(9)]
    out.append("IMB %d %s" % (ncpu, " ".join(map(str, loads))))
for _ in range(60):
    cnt = rng.randrange(0, 8)
    pairs = []
    for _ in range(cnt):
        pairs.append(str(rng.choice([1, 2, 3, 7, 15, 255])))
        pairs.append(str(rng.randrange(0, 224)))
    idle = rng.randrange(0, 4)
    running = rng.choice([-1, 0, 10, 100])
    out.append(f"MIG {idle} {running} {cnt} {' '.join(pairs)}")
for _ in range(60):
    out.append(f"PART {rng.randrange(0, 1000000)}")

with open("cases.txt", "w") as f:
    f.write("\n".join(out) + "\n")
print(f"{len(out)} cases")
