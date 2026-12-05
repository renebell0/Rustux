#!/usr/bin/env python3
"""Generate the qemu booter-format fixture for the nvdriver firmware-loader
selftest. The layout satisfies nv_rs_core::gpu::ga10x_gsp::parse_booter's
nvfw_bin_hdr + hs_header_v2 + hs_load_header_v2 walks exactly — every
indirect offset lands on a real u32, imem/dmem sizes are nonzero and
256-aligned, imem/dmem/sig extents fit inside image_len, count==1."""
import struct
import sys

out = bytearray(0x600)


def w32(off, val):
    out[off:off + 4] = struct.pack('<I', val)


w32(0x00, 0x10de)   # nvfw magic
w32(0x0c, 0x40)     # hs header offset
w32(0x10, 0x100)    # data_off
w32(0x14, 0x400)    # data_size (image_len)
# hs header at 0x40
w32(0x40, 0x500)    # sig_prod_off (blob-relative)
w32(0x44, 0x100)    # sig_prod_size
w32(0x48, 0x60)     # ptr -> patch_loc u32
w32(0x4c, 0x64)     # ptr -> patch_sig u32
w32(0x50, 0x70)     # meta offset
w32(0x58, 0x68)     # ptr -> count u32
w32(0x5c, 0x80)     # load header offset
# indirection targets
w32(0x60, 0x300)    # patch_loc (image-relative sig base)
w32(0x64, 0)        # patch_sig
w32(0x68, 1)        # sig count
# meta at 0x70
w32(0x70, 1)        # fuse_ver
w32(0x74, 0x400)    # engine_id (GSP bit)
w32(0x78, 1)        # ucode_id
# load header at 0x80
w32(0x88, 0x200)    # dmem_base_img
w32(0x8c, 0x100)    # dmem_size
w32(0x94, 0)        # imem_base_img / boot_addr
w32(0x98, 0x200)    # imem_size
# image data 0x100..0x500: deterministic nonzero fill
for i in range(0x100, 0x500):
    out[i] = (i * 7 + 3) & 0xff
# signature region 0x500..0x600
for i in range(0x500, 0x600):
    out[i] = (i * 13 + 5) & 0xff

with open(sys.argv[1] if len(sys.argv) > 1 else 'kernel/user/gsp-test.bin', 'wb') as f:
    f.write(out)
