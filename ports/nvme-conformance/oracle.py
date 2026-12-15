# oracle.py — independent differential check for the port: a Python
# implementation of the same nine formulas, replayed against the C
# reference (`ref_nvme.c` via `drv-main.c`) on the edge cases in
# `oracle-inputs.jsonl` plus 300 seeded random inputs per function
# (seed 586). 2781 cases, 0 mismatches at last run. This is the
# rung-97 pattern (independent reference + diff) while the
# rust-anything record/diff/gate needs the build lock.
import json, os, random, subprocess, sys, tempfile
PORT_DIR = os.path.dirname(os.path.abspath(__file__))
M = (1 << 64) - 1
def u(x): return x & M
def dbl(qid, cq, dstrd): return u(0x1000 + u(u(2*qid) + cq) * u(4 << (dstrd & 63)))
def dbl_val(tail, size): return 0 if size == 0 else tail % size
def dsm_ranges(nsec, done):
    r = u(nsec - done) // 1024
    return min(max(r, 1), 128)
def dsm_cmds(nsec):
    if nsec > (1 << 24): return 0
    done = cmds = 0
    while done < nsec:
        done += dsm_ranges(nsec, done) * 1024; cmds += 1
    return cmds
def wz_cmds(nsec):
    if nsec > (1 << 24): return 0
    done = cmds = 0
    while done < nsec:
        n = min(nsec - done, 65536); done += n; cmds += 1
    return cmds
def rw_cmds(c): return u(c + 7) // 8
def cq_decode(dw3):
    d = dw3 & 0xffffffff
    return (d & 0xffff) | (((d >> 16) & 1) << 16) | (((d >> 17) & 0x7ff) << 32)
def lbads(l): return 1 << (l if l < 15 else 15)
def ioctl_kind(req):
    return {0x41B5:1, 0xC0484E41:1, 0x41B7:2, 0xC0484E43:2, 0x4E44:3, 0x4E45:4, 0x4E46:5, 0x4E40:6}.get(req, 0)
DRV = os.path.join(tempfile.gettempdir(), "nvme-oracle-drv")
subprocess.check_call(["cc", "-O1", "-w", "-o", DRV, os.path.join(PORT_DIR, "drv-main.c"), os.path.join(PORT_DIR, "ref_nvme.c")])
F = {"nvme_dbl": (dbl, 3), "nvme_dbl_val": (dbl_val, 2), "nvme_dsm_ranges": (dsm_ranges, 2),
     "nvme_dsm_cmds": (dsm_cmds, 1), "nvme_wz_cmds": (wz_cmds, 1), "nvme_rw_cmds": (rw_cmds, 1),
     "nvme_cq_decode": (cq_decode, 1), "nvme_lbads": (lbads, 1), "nvme_ioctl_kind": (ioctl_kind, 1)}
cases = []
for line in open(os.path.join(PORT_DIR, "oracle-inputs.jsonl")):
    o = json.loads(line); cases.append((o["fn"], o["args"]))
rng = random.Random(586)
EDGE = [0, 1, 2, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 1023, 1024, 1025, 65535, 65536, 65537,
        131071, 131072, 131073, 16777215, 16777216, 16777217, 2**32-1, 2**32, 2**63-1, 2**63, 2**64-1,
        0x41B5, 0x41B7, 0x4E40, 0x4E44, 0x4E45, 0x4E46, 0xC0484E41, 0xC0484E42, 0xC0484E43, 0x2285, 0x127F]
for fn, (f, n) in F.items():
    for _ in range(300):
        args = []
        for _ in range(n):
            args.append(rng.choice(EDGE) if rng.random() < 0.5 else rng.getrandbits(64))
        cases.append((fn, args))
fails = 0
for fn, args in cases:
    want = F[fn][0](*args)
    got = int(subprocess.check_output([DRV, fn] + [str(a) for a in args]).decode().strip())
    if got != want:
        fails += 1
        print("MISMATCH", fn, args, "c=", got, "py=", want)
        if fails > 5: break
print(f"oracle diff: {len(cases)} cases, {fails} mismatches")
sys.exit(1 if fails else 0)
