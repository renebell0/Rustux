#!/usr/bin/env python3
"""Independent evdev model (spec-derived) + deterministic case generator.

Model of the Rustux evdev ring as specified in ports/evdev/README.md:
records (sec,usec,type,code,value), cap 128, PS/2 KEY+SYN pairs,
virtio typed passthrough with trailing-SYN completion, key/LED
state, repeat state, pid-keyed grab with explicit DIE reclaim, read
chunking, FIONREAD, EVIOCGBIT/KEY/LED/SW/PROP answers, KEYCODE map.

This model was written from the spec summary in README.md, NOT by
translating the kernel Rust. ref_evdev.c is a second independent
implementation of the same summary; diff.py requires both to agree
on every generated case (record -> diff).

Usage: python3 model.py   # writes cases.txt + expected.txt
"""
import random
import sys

CAP = 128
KEY_MAX = 0x2FF
LED_MAX = 0x0F
EV_SYN, EV_KEY, EV_MSC, EV_LED = 0, 1, 4, 0x11

E0_MAP = {0x1C: 96, 0x1D: 97, 0x35: 98, 0x38: 100, 0x47: 102, 0x48: 103,
          0x49: 104, 0x4B: 105, 0x4D: 106, 0x4F: 107, 0x50: 108, 0x51: 109,
          0x52: 110, 0x53: 111, 0x5B: 125, 0x5C: 126}


def default_keybits():
    b = bytearray(96)
    for lo, hi in ((1, 0x46), (0x57, 0x58), (96, 111), (125, 126)):
        for c in range(lo, hi + 1):
            b[c // 8] |= 1 << (c % 8)
    return bytes(b)


KEYBITS = default_keybits()
EVBITS = bytes([0x03, 0, 0x12, 0])
LEDBITS = bytes([0x07, 0])


def keycode(sc):
    if sc & 0x100:
        return E0_MAP.get(sc & 0xFF)
    c = sc & 0xFF
    if 1 <= c <= 0x46 or 0x57 <= c <= 0x58:
        return c
    return None


class Model:
    def __init__(self):
        self.ring = []          # (sec, usec, ty, code, val)
        self.tick = 0
        self.key = bytearray(96)
        self.led = 0
        self.rep = [250, 33]
        self.grab = 0           # owner pid, 0 = free
        self.need_syn = False

    def stamp(self):
        t = self.tick
        self.tick += 1
        return (t // 100, (t % 100) * 10000)

    def push_rec(self, ty, code, val):
        if len(self.ring) >= CAP:
            return False
        sec, usec = self.stamp()
        self.ring.append((sec, usec, ty, code, val))
        return True

    def key_set(self, code, val):
        if code > KEY_MAX:
            return
        if val == 0:
            self.key[code // 8] &= ~(1 << (code % 8))
        else:
            self.key[code // 8] |= 1 << (code % 8)

    def ps2(self, code, val):
        if len(self.ring) + 2 > CAP:
            return "drop"
        self.key_set(code, val)
        self.push_rec(EV_KEY, code, val)
        self.push_rec(EV_SYN, 0, 0)
        return "ok"

    def ext(self, ty, code, val):
        if ty == EV_KEY:
            if code > KEY_MAX or not 0 <= val <= 2:
                return "drop"
            self.key_set(code, val)
            self.push_rec(EV_KEY, code, val)
            self.need_syn = True
        elif ty == EV_SYN:
            if code > 2:
                return "drop"
            self.push_rec(EV_SYN, code, 0)
            self.need_syn = False
        elif ty == EV_MSC:
            self.push_rec(EV_MSC, code, val)
            self.need_syn = True
        elif ty == EV_LED:
            if code > LED_MAX or not 0 <= val <= 1:
                return "drop"
            if val:
                self.led |= 1 << code
            else:
                self.led &= ~(1 << code)
            self.push_rec(EV_LED, code, val)
            self.need_syn = True
        else:
            return "drop"
        return "ok"

    def vin_sync(self):
        if self.need_syn:
            self.push_rec(EV_SYN, 0, 0)
            self.need_syn = False
        return "ok"

    def visible(self, pid):
        return self.grab == 0 or self.grab == pid

    def read(self, length, pid, nonblock):
        if length < 24:
            return "EINVAL"
        if not self.visible(pid):
            return "EAGAIN" if nonblock else "BLOCK"
        n = min(length // 24, len(self.ring))
        if n == 0:
            return "EAGAIN" if nonblock else "BLOCK"
        recs = self.ring[:n]
        del self.ring[:n]
        out = " ".join("%d,%d,%d,%d,%d" % r for r in recs)
        return "OK %d %s" % (n * 24, out)

    def fionread(self, pid):
        return str(len(self.ring) * 24 if self.visible(pid) else 0)

    def grab_op(self, pid, arg):
        if arg == 1:
            if self.grab != 0 and self.grab != pid:
                return "EBUSY"
            self.grab = pid
            return "ok"
        if arg == 0:
            if self.grab != 0 and self.grab != pid:
                return "EINVAL"
            self.grab = 0
            return "ok"
        return "EINVAL"

    def die(self, pid):
        if self.grab == pid:
            self.grab = 0
        return "ok"

    def bit(self, ev, length):
        if ev > 0x1F:
            return "EINVAL"
        if ev == 0:
            need = EVBITS
        elif ev == 1:
            need = KEYBITS
        elif ev == 0x11:
            need = LEDBITS
        elif ev == 0x14:
            need = bytes([0x03, 0, 0, 0])
        else:
            return "00" * length
        take = need[:length]
        return take.hex()

    def inject(self, recs):
        for (ty, code, val) in recs:
            if ty == EV_SYN:
                if code > 2:
                    return "EINVAL"
                self.ext(EV_SYN, code, 0)
            elif ty == EV_KEY:
                if code > KEY_MAX or not 0 <= val <= 2:
                    return "EINVAL"
                self.ext(EV_KEY, code, val)
            elif ty == EV_LED:
                if code > LED_MAX or not 0 <= val <= 1:
                    return "EINVAL"
                self.ext(EV_LED, code, val)
            elif ty == EV_MSC:
                self.ext(EV_MSC, code, val)
            else:
                return "EINVAL"
        return "ok"


def apply(m, line):
    p = line.split()
    op = p[0]
    if op == "PS2":
        return m.ps2(int(p[1]), int(p[2]))
    if op == "VIN":
        return m.ext(int(p[1]), int(p[2]), int(p[3]))
    if op == "VIN_SYNC":
        return m.vin_sync()
    if op == "READ":
        return m.read(int(p[1]), int(p[2]), p[3] == "nb")
    if op == "FIONREAD":
        return m.fionread(int(p[1]))
    if op == "GRAB":
        return m.grab_op(int(p[1]), int(p[2]))
    if op == "DIE":
        return m.die(int(p[1]))
    if op == "KEYSTATE":
        return bytes(m.key).hex()
    if op == "LED":
        return "%02x" % m.led
    if op == "BIT":
        return m.bit(int(p[1]), int(p[2]))
    if op == "REPGET":
        return "%d %d" % tuple(m.rep)
    if op == "REPSET":
        m.rep = [int(p[1]), int(p[2])]
        return "ok"
    if op == "KEYCODE":
        kc = keycode(int(p[1]))
        return str(kc) if kc is not None else "EINVAL"
    if op == "WRITE":
        n = int(p[1])
        recs = []
        # records follow on the next n lines; handled by caller
        return ("WRITE", n)
    if op == "REC":
        return ("REC", int(p[1]), int(p[2]), int(p[3]))
    if op == "WRITE_BAD_LEN":
        return "EINVAL"
    raise ValueError(line)


def main():
    rng = random.Random(94)
    ops = []
    # Directed prefix: every path at least once.
    ops += [
        "BIT 0 4", "BIT 1 96", "BIT 17 2", "BIT 20 4", "BIT 2 4", "BIT 32 4",
        "BIT 1 8", "BIT 0 8", "KEYSTATE", "LED", "REPGET",
        "REPSET 100 50", "REPGET", "REPSET 250 33",
        "KEYCODE 30", "KEYCODE 328", "KEYCODE 127", "KEYCODE 256",
        "PS2 30 1", "READ 48 7 blk", "KEYSTATE",
        "PS2 30 0", "READ 48 7 blk", "KEYSTATE",
        "VIN 1 42 1", "VIN 0 0 0", "READ 48 7 blk",
        "VIN 1 42 0", "VIN_SYNC", "READ 48 7 blk",
        "VIN 2 0 5", "VIN 17 1 1", "VIN_SYNC", "LED", "READ 96 7 blk",
        "VIN 3 0 0", "VIN 1 768 1", "VIN 1 30 3", "VIN 0 9 0",
        "GRAB 7 1", "FIONREAD 8", "FIONREAD 7",
        "PS2 44 1", "READ 48 8 blk", "READ 48 7 blk",
        "GRAB 8 1", "GRAB 8 0", "GRAB 7 0",
        "GRAB 7 1", "DIE 7", "GRAB 8 1", "GRAB 8 0",
        "GRAB 7 2", "READ 23 7 nb", "READ 24 7 nb", "READ 25 7 nb",
        "WRITE 2", "REC 1 30 1", "REC 0 0 0",
        "WRITE 2", "REC 1 30 3", "REC 0 0 0",
        "WRITE 1", "REC 2 0 1",
        "WRITE_BAD_LEN",
        "READ 48 7 blk", "KEYSTATE",
        "WRITE 2", "REC 17 1 1", "REC 0 0 0", "LED",
        "WRITE 2", "REC 17 1 0", "REC 0 0 0", "LED",
        "WRITE 2", "REC 17 15 1", "REC 0 0 0", "LED",
        "WRITE 2", "REC 17 15 0", "REC 0 0 0", "LED",
    ]
    # Ring overflow: 70 PS/2 keys = 140 records > 128 cap.
    for i in range(70):
        ops.append("PS2 %d 1" % (30 + (i % 10)))
    ops += ["FIONREAD 7", "READ 3072 7 blk", "FIONREAD 7", "KEYSTATE"]
    # Random tail.
    pids = [7, 8, 9]
    for _ in range(300):
        r = rng.random()
        pid = rng.choice(pids)
        if r < 0.30:
            ops.append("PS2 %d %d" % (rng.randint(1, 120), rng.randint(0, 1)))
        elif r < 0.50:
            ty = rng.choice([0, 1, 1, 4, 17, 2, 3])
            ops.append("VIN %d %d %d" % (ty, rng.randint(0, 800), rng.randint(0, 3)))
            if rng.random() < 0.5:
                ops.append("VIN_SYNC")
        elif r < 0.62:
            ops.append("READ %d %d %s" % (rng.choice([0, 23, 24, 25, 47, 48, 49, 96, 192]), pid,
                                          rng.choice(["nb", "blk"])))
        elif r < 0.68:
            ops.append("FIONREAD %d" % pid)
        elif r < 0.74:
            ops.append("GRAB %d %d" % (pid, rng.choice([0, 1, 1, 2])))
        elif r < 0.78:
            ops.append("DIE %d" % pid)
        elif r < 0.84:
            ops.append("BIT %d %d" % (rng.choice([0, 1, 2, 17, 20, 31, 32]), rng.choice([0, 2, 4, 8, 96])))
        elif r < 0.88:
            ops.append("KEYSTATE")
        elif r < 0.92:
            ops.append("LED")
        elif r < 0.96:
            ops.append("KEYCODE %d" % rng.choice([1, 30, 58, 70, 87, 88, 127, 256, 328, 511]))
        else:
            n = rng.randint(1, 3)
            ops.append("WRITE %d" % n)
            for _ in range(n):
                ops.append("REC %d %d %d" % (rng.choice([0, 1, 4, 17, 2]),
                                             rng.randint(0, 800), rng.randint(0, 3)))
    m = Model()
    out_lines = []
    i = 0
    while i < len(ops):
        line = ops[i]
        r = apply(m, line)
        if isinstance(r, tuple) and r[0] == "WRITE":
            n = r[1]
            recs = []
            for j in range(n):
                rr = apply(m, ops[i + 1 + j])
                assert rr[0] == "REC"
                recs.append(rr[1:])
            out_lines.append(m.inject(recs))
            i += 1 + n
        else:
            out_lines.append(r)
            i += 1
    with open("cases.txt", "w") as f:
        f.write("\n".join(ops) + "\n")
    with open("expected.txt", "w") as f:
        f.write("\n".join(out_lines) + "\n")
    print("cases: %d ops, %d outputs" % (len(ops), len(out_lines)))


if __name__ == "__main__":
    main()
