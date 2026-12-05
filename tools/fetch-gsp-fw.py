#!/usr/bin/env python3
"""Fetch + verify + structurally validate the GA102 GSP-RM firmware blob.

Hardware-prep tool for the nvdriver M3 bring-up. The pinned vendor core
(db720ba) is built against exactly 580.178.04 — linux-firmware does NOT
carry it (only 535.113.01/570.144 for ga102), so acquisition extracts
firmware/gsp_ga10x.bin from NVIDIA's official driver package.

Usage:
    python3 tools/fetch-gsp-fw.py [--run PATH] [--out DIR]

    --run PATH   use an already-downloaded NVIDIA-Linux-x86_64-580.178.04.run
                 instead of downloading (397 MiB)
    --out DIR    install destination for gsp.bin (default: print only)

Steps: download/locate the .run, extract ONLY the firmware member (the
.run is a self-extracting archive; --extract-only unpacks the payload
tree — firmware is a small fraction, the tree is cleaned up after),
sha256-verify against the pinned digest, ELF-structurally validate the
sections the boot chain requires (.fwimage/.fwversion/.fwsignature_ga10x),
report the .fwversion string and confirm it matches the pin.

The blob is NOT committed to git (72 MiB proprietary-redistributable);
the hardware session re-runs this tool on the boot host.
"""
import argparse, hashlib, os, struct, subprocess, sys, tempfile

RUN_URL = ('https://download.nvidia.com/XFree86/Linux-x86_64/580.178.04/'
           'NVIDIA-Linux-x86_64-580.178.04.run')
RUN_SIZE = 397214534
# sha256 of the NVIDIA-Linux-x86_64-580.178.04.run firmware member
# gsp_ga10x.bin, captured from the first verified fetch (run-539n).
BLOB_SHA256 = '3b89a63f2e7a0b496113d6e727564e902456fd81017b21d35d3eaba76b24dab2'
BLOB_SIZE = 75028464
PIN_VERSION = '580.178.04'

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for blk in iter(lambda: f.read(1 << 20), b''):
            h.update(blk)
    return h.hexdigest()

def extract_fw(run_path, workdir):
    """Extract just the firmware tree using the package's own extractor."""
    out = os.path.join(workdir, 'pkg')
    os.makedirs(out, exist_ok=True)
    r = subprocess.run(['sh', run_path, '--extract-only', '--target', out],
                       capture_output=True)
    if r.returncode != 0:
        # older makeself versions don't accept --target ordering variations
        r = subprocess.run(['sh', run_path, '-x'],
                           capture_output=True, cwd=workdir)
    return out

def elf_sections(path):
    """Parse ELF64 section headers — enough for structural validation."""
    with open(path, 'rb') as f:
        data = f.read(64)
        if data[:4] != b'\x7fELF' or data[4] != 2:
            return None, 'not an ELF64'
        f.seek(0x28)  # e_shoff in the ELF64 header (0x20 is e_phoff)
        e_shoff = struct.unpack('<Q', f.read(8))[0]
        f.seek(0x3A)
        e_shentsize = struct.unpack('<H', f.read(2))[0]
        e_shnum = struct.unpack('<H', f.read(2))[0]
        e_shstrndx = struct.unpack('<H', f.read(2))[0]
        f.seek(e_shoff + e_shstrndx * e_shentsize)
        shstr_hdr = f.read(e_shentsize)
        strtab_off = struct.unpack('<Q', shstr_hdr[0x18:0x20])[0]
        secs = {}
        for i in range(e_shnum):
            f.seek(e_shoff + i * e_shentsize)
            hdr = f.read(e_shentsize)
            name_off = struct.unpack('<I', hdr[:4])[0]
            sh_off = struct.unpack('<Q', hdr[0x18:0x20])[0]
            sh_size = struct.unpack('<Q', hdr[0x20:0x28])[0]
            f.seek(strtab_off + name_off)
            name = b''
            while True:
                c = f.read(1)
                if c == b'\x00' or not c:
                    break
                name += c
            secs[name.decode('ascii', 'replace')] = (sh_off, sh_size)
        return secs, None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run')
    ap.add_argument('--out')
    args = ap.parse_args()

    run_path = args.run
    if not run_path:
        run_path = '/tmp/NVIDIA-580.178.04.run'
        if not os.path.exists(run_path):
            print(f'downloading {RUN_URL} (397 MiB)...', flush=True)
            subprocess.run(['curl', '-fSL', '-o', run_path, RUN_URL], check=True)
    sz = os.path.getsize(run_path)
    print(f'run package: {sz} bytes')
    if sz != RUN_SIZE:
        print(f'WARNING: size differs from first-verified {RUN_SIZE}', flush=True)

    with tempfile.TemporaryDirectory() as td:
        print('extracting firmware member...', flush=True)
        tree = extract_fw(run_path, td)
        fw = None
        for root, _dirs, files in os.walk(tree):
            for fn in files:
                if fn == 'gsp_ga10x.bin':
                    fw = os.path.join(root, fn)
        if not fw:
            # some package versions place firmware directly in the root
            for root, _dirs, files in os.walk(td):
                for fn in files:
                    if fn == 'gsp_ga10x.bin':
                        fw = os.path.join(root, fn)
        if not fw:
            print('FAIL: gsp_ga10x.bin not found in package', flush=True)
            return 1
        blob = open(fw, 'rb').read()
        digest = sha256(fw)
        print(f'gsp_ga10x.bin: {len(blob)} bytes sha256 {digest}')
        if len(blob) != BLOB_SIZE or digest != BLOB_SHA256:
            print('FAIL: digest/size mismatch against the run-539n pin — '
                  'do NOT boot an unverified blob')
            return 1

        secs, err = elf_sections(fw)
        if err:
            print(f'FAIL: {err}')
            return 1
        need = ['.fwimage', '.fwversion', '.fwsignature_ga10x']
        missing = [s for s in need if s not in secs]
        if missing:
            print(f'FAIL: missing sections {missing}; have {sorted(secs)}')
            return 1
        for s in need:
            print(f'  {s}: off {secs[s][0]:#x} size {secs[s][1]:#x}')
        # .fwversion carries the version string the loader enforces
        off, size = secs['.fwversion']
        with open(fw, 'rb') as f:
            f.seek(off)
            ver = f.read(min(size, 64)).split(b'\x00')[0].decode('ascii', 'replace')
        print(f'  fwversion string: {ver!r}')
        if PIN_VERSION not in ver:
            print(f'FAIL: version mismatch — pin requires {PIN_VERSION}')
            return 1
        if args.out:
            os.makedirs(args.out, exist_ok=True)
            dst = os.path.join(args.out, 'gsp.bin')
            with open(dst, 'wb') as f:
                f.write(blob)
            print(f'installed: {dst}')
        print('PASS: blob structurally valid for the 580.178.04 boot chain')
    return 0

if __name__ == '__main__':
    sys.exit(main())
