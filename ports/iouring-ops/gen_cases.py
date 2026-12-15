#!/usr/bin/env python3
"""Generate deterministic inputs.jsonl for the iouring-ops port.

Each line is {"fn": name, "args": [...]} for `rust-anything record
--inputs`. Coverage is deliberate, not random:
  - uring_op_supported: every op in -5..70.
  - uring_op_classify: for every op in -2..70, the all-zero vector,
    one op-specific valid vector, and one vector per validated field
    with only that field bad; plus TIMEOUT/LINK_TIMEOUT timespec x
    count/posted matrix, plus 6 seeded pseudo-random vectors per op.
Field order (must match wrappers.c / port.rs):
  op, fd, off, addr, len, rwf, ioprio, bufidx, fidx, a3,
  ts_null, ts_sec, ts_nsec, posted
"""
import json
import random
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent / "rust" / "wrappers-rs" / "inputs.jsonl"

U64MAX = 0xFFFFFFFFFFFFFFFF
# A plausible valid vector per op (fd/off/addr/len/rwf/ioprio/bufidx/fidx/a3).
VALID = {
    0: (0, 0, 0, 0, 0, 0, 0, 0, 0),
    1: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    2: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    3: (3, 0, 0, 0, 0, 0, 0, 0, 0),
    6: (3, 0, 0, 0, 1, 0, 0, 0, 0),
    7: (3, 0, 0, 0, 0, 0, 0, 0, 0),
    8: (3, 0, 0, 0, 0, 0, 0, 0, 0),
    9: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    10: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    11: (0, 0, 0, 0, 0, 0, 0, 0, 0),  # ts via ts_* fields below
    12: (0, 0, 0x1234, 0, 0, 0, 0, 0, 0),
    13: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    14: (0, 0, 0, 0, 0, 0, 0, 0, 0),
    15: (0, 0, 0, 0, 0, 0, 0, 0, 0),
    16: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    17: (3, 0, 4096, 0, 0, 0, 0, 0, 0),
    18: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    19: (3, 0, 0, 0, 0, 0, 0, 0, 0),
    21: (3, 0x2000, 0x1000, 0xFFF, 0, 0, 0, 0, 0),
    22: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    23: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    24: (3, 0, 0, 0, 0, 0, 0, 0, 0),
    25: (0, 0, 0x1000, 4096, 0, 0, 0, 0, 0),
    26: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    27: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    28: (3, 0x3000, 0x1000, 24, 0, 0, 0, 0, 0),
    29: (3, 5, 0x1000, 1, 0, 0, 0, 0, 0),
    30: (5, -1, U64MAX, 16, 0, 0, 0, 3, 0),
    33: (5, 0, 0, 16, 0, 0, 0, 3, 0),
    34: (3, 0, 0, 1, 0, 0, 0, 0, 0),
    35: (3, 0x2000, 0x1000, 0xFFFFFF9C, 0, 0, 0, 0, 0),
    36: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    37: (3, 0, 0x1000, 0o755, 0, 0, 0, 0, 0),
    38: (3, 0x2000, 0x1000, 0, 0, 0, 0, 0, 0),
    39: (3, 0x2000, 0x1000, 0xFFFFFF9C, 0, 0, 0, 0, 0),
    41: (3, 0x2000, 0x1000, 16, 0, 0, 0, 0, 0),
    42: (0, 0x2000, 0x1000, 16, 0, 0, 0, 0, 0),
    43: (3, 0x2000, 0x1000, 16, 0, 0, 0, 0, 0),
    44: (0, 0x2000, 0x1000, 16, 0, 0, 0, 0, 0),
    45: (1, 2, 0, 0, 0, 0, 0, 0, 0),
    55: (3, 10, 0, 0, 0, 0, 0, 0, 0),
    56: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    57: (3, 0, 0, 5, 0, 0, 0, 0, 0),
    62: (0, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    4: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    5: (3, 0, 0x1000, 16, 0, 0, 0, 0, 0),
    20: (-1, 1, 0x1000, 1, 0, 0, 0, 0, 0),
    31: (2, 10, 0x1000, 32, 0, 0, 7, 0, 0),
    32: (1, 0, 0, 0, 0, 0, 7, 0, 0),
    40: (4, 0xd01, 0, 123, 0, 0, 0, 0, 0),
    47: (3, 0, 0x1000, 16, 0, 4, 0, 0, 0),
    48: (3, 0, 0x1000, 0, 0, 0, 0, 0, 0),
    50: (99, 0x2000, 0, 1, 0, 0, 0, 4, 0),
    51: (2, 42, 0x1000, 0, 0, 0, 0, 0, 0xFFFFFFFF),
    52: (2, 1, 0x1000, 0, 0, 0, 0, 0, 0xFFFFFFFF),
    53: (0, 0, 0x1000, 2, 0, 0, 0, 0, 0),
    54: (0, 0, 0, 0, 0, 0, 0, 0, 0),
    59: (3, 0, 0x1000, 2, 0, 0, 0, 0, 0),
    60: (3, 0, 0x1000, 1, 0, 0, 0, 0, 0),
    46: (3, 0, 0, 0, 0, 0, 0, 0, 0),
    49: (3, 0, 0, 0, 0, 0, 7, 0, 0),
    58: (3, 0, 0, 0, 0, 2, 0, 0, 0),
    0: (-1, 1, 2, 0, 0x21, 0, 0, 0, 0),
    61: (3, 0, 0x1000, 1, 0, 0, 0, 0, 0),
}
# Valid vectors for ops not listed (unsupported etc.): all zeros.
# Timespec for the valid vector: present (ts_null=0, 1s) for 11/15.
TS_VALID = {11: (0, 1, 0), 15: (0, 1, 0)}


def cls(op, v, ts=(1, 0, 0), posted=0):
    fd, off, addr, ln, rwf, ioprio, bufidx, fidx, a3 = v
    return {
        "fn": "uring_op_classify",
        "args": [op, fd, off, addr, ln, rwf, ioprio, bufidx, fidx, a3,
                 ts[0], ts[1], ts[2], posted],
    }


def main():
    cases = []
    for op in range(-5, 71):
        cases.append({"fn": "uring_op_supported", "args": [op]})
    rng = random.Random(644)
    pools = {
        "fd": [-1, 0, 1, 3, 99],
        "off": [-1, 0, 1, 10, 4096],
        "addr": [0, 1, 0x1000, 0x1001, U64MAX],
        "len": [0, 1, 16, 24, 4096, 0x80000000, 0xFFFFFFFF],
        "rwf": [0, 1, 2, 7, 8, 0x200, 0xFFFFFFFF],
        "small": [0, 1, 2, 0xFFFF, 0x10000],
    }
    for op in range(-2, 71):
        base = list(VALID.get(op, (0, 0, 0, 0, 0, 0, 0, 0, 0)))
        ts = TS_VALID.get(op, (1, 0, 0))
        # all-zero vector
        cases.append(cls(op, (0, 0, 0, 0, 0, 0, 0, 0, 0)))
        # op-specific valid vector
        cases.append(cls(op, tuple(base), ts))
        # one-field-bad vectors (each validated field, one at a time)
        for i, bad in ((1, -2), (1, 5), (2, -1), (2, 1), (3, 0x1001),
                       (3, U64MAX), (4, 1), (4, 0x80000000),
                       (5, 1), (5, 8), (6, 1), (7, 1), (8, 1)):
            v = list(base)
            v[i] = bad
            cases.append(cls(op, tuple(v), ts))
        # timeout matrix for 11/15
        if op in (11, 15):
            for tsv, ln, posted in (
                ((0, 0, 0), 0, 0), ((0, 0, 0), 1, 0), ((0, 0, 0), 1, 1),
                ((0, 0, 0), 2, 1), ((0, 1, 0), 0, 0), ((0, 1, 0), 1, 2),
                ((0, 0, 1000000000), 0, 0), ((0, -1, 0), 0, 0),
                ((0, 0, -1), 0, 0), ((1, 0, 0), 0, 0), ((1, 0, 0), 3, 2),
                ((1, 0, 0), 3, 3),
            ):
                v = list(base)
                v[4] = ln
                cases.append(cls(op, tuple(v), tsv, posted))
        # seeded pseudo-random vectors
        for _ in range(6):
            v = (rng.choice(pools["fd"]), rng.choice(pools["off"]),
                 rng.choice(pools["addr"]), rng.choice(pools["len"]),
                 rng.choice(pools["rwf"]), rng.choice(pools["small"]),
                 rng.choice(pools["small"]), rng.choice(pools["small"]),
                 rng.choice(pools["addr"]))
            tsv = (rng.choice([0, 1]), rng.choice([-1, 0, 1]),
                   rng.choice([-1, 0, 999999999, 1000000000]))
            cases.append(cls(op, v, tsv, rng.choice([0, 1, 2, 5])))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")
    print(f"wrote {len(cases)} cases to {OUT}")


if __name__ == "__main__":
    sys.exit(main())
