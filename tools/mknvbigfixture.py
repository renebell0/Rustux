#!/usr/bin/env python3
"""Generate the large-file firmware-transport fixture (kernel/user/gsp-big.bin).

5 MiB of deterministic pattern bytes — large enough to span dozens of
order-5 scattered chunks (real hardware-day staging geometry) while small
enough to cost nothing in the standard qemu gate. Pattern: byte[i] =
(i*31+7)&0xff with a distinct inversion every 128 KiB chunk boundary so
crossing corruption is detectable by position, plus a magic head/tail.
Not committed to git — regenerated at build time.
"""
import os, sys

SIZE = 5 << 20
out = bytearray(SIZE)
for i in range(SIZE):
    b = (i * 31 + 7) & 0xFF
    if i % (128 << 10) < 4:
        b ^= 0xA5  # boundary tag — position-detectable corruption check
    out[i] = b
out[0:8] = b'NVBIGFW\x01'
out[-8:] = b'ENDNVFW\x01'
dst = sys.argv[1] if len(sys.argv) > 1 else 'kernel/user/gsp-big.bin'
with open(dst, 'wb') as f:
    f.write(out)
print(f'{dst}: {SIZE} bytes')
