#!/usr/bin/env python3
"""Generate the run-593 migration decision cases.

Sweep: masks (empty, singletons, pairs, all-ones, high-bit,
out-of-range bit) x cpus (0..8, 63, 64) x runnable x local_pick
x running_cpu (none, 0, 1, 2, 8, 64). One case per line:
  mask_hex cpu runnable local_pick running_cpu
"""
import itertools

MASKS = [
    0x0, 0x1, 0x2, 0x3, 0x5, 0xA, 0xFF, 0x100,
    0x10000000000, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF,
]
CPUS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 63, 64]
RUNNING = [-1, 0, 1, 2, 8, 64]

if __name__ == "__main__":
    n = 0
    with open("cases.txt", "w") as f:
        for mask, cpu, runnable, local_pick, running in itertools.product(
            MASKS, CPUS, (0, 1), (0, 1), RUNNING
        ):
            f.write(f"{mask:x} {cpu} {runnable} {local_pick} {running}\n")
            n += 1
    print(f"cases: {n}")
