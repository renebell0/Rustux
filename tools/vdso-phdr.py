#!/usr/bin/env python3
"""Extend the vdso's first PT_LOAD back over the ELF header+phdrs.

ld lays the first section at file offset 0x1000 so the headers at
file [0,0x1000) fall outside every PT_LOAD — but glibc's setup_vdso
needs AT_SYSINFO_EHDR to point at a real ELF header whose first
LOAD p_vaddr equals that address (l_addr = ehdr - p_vaddr must be
0 for the prelinked absolute d_ptrs to stay correct). Patching the
first phdr to offset 0 / vaddr VDSO_VA / sizes +0x1000 makes the
image a contiguous file[X] -> VDSO_VA+X mapping, exactly like
Linux's own vdso. The second (RW .dynamic) LOAD is untouched.
"""
import struct
import sys

VDSO_VA = 0x7F8000000000
HDR_PAGE = 0x1000


def main(path: str) -> None:
    d = bytearray(open(path, "rb").read())
    phoff = struct.unpack_from("<Q", d, 32)[0]
    p_type, p_flags = struct.unpack_from("<II", d, phoff)
    p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, _ = struct.unpack_from(
        "<QQQQQQ", d, phoff + 8
    )
    assert p_type == 1, f"first phdr is not PT_LOAD (type {p_type})"
    assert p_offset == HDR_PAGE, f"unexpected first LOAD offset {p_offset:#x}"
    assert p_vaddr == VDSO_VA + HDR_PAGE, f"unexpected vaddr {p_vaddr:#x}"
    struct.pack_into("<Q", d, phoff + 8, 0)                # p_offset
    struct.pack_into("<Q", d, phoff + 16, VDSO_VA)         # p_vaddr
    struct.pack_into("<Q", d, phoff + 24, VDSO_VA)         # p_paddr
    struct.pack_into("<Q", d, phoff + 32, p_filesz + HDR_PAGE)
    struct.pack_into("<Q", d, phoff + 40, p_memsz + HDR_PAGE)
    open(path, "wb").write(d)


if __name__ == "__main__":
    main(sys.argv[1])
