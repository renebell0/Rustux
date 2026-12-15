//! Rust port of wrappers.c / drm_gem_ref.c — mirrors
//! klib::drm_gem (dumb_layout, format_to_virtio, vgpu_encode).
fn dumb_layout(w: u32, h: u32, bpp: u32, flags: u32) -> (i32, u32, u64) {
    if bpp != 32 || flags != 0 || w == 0 || h == 0 {
        return (-22, 0, 0);
    }
    let p = w as u64 * 4;
    if p > 0xffff_ffff {
        return (-12, 0, 0);
    }
    let sz = (p * h as u64 + 4095) & !4095;
    if sz > 64 * 1024 * 1024 {
        return (-12, 0, 0);
    }
    (0, p as u32, sz)
}
fn fmt_map(f: u32) -> i32 {
    match f {
        0x3432_5258 => 2,
        0x3432_5241 => 1,
        0x3432_4258 => 134,
        0x3432_4241 => 68,
        _ => -1,
    }
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn vgpu_encode(cmd: u32, a: u32, b_: u32, c: u32, d: u32, buf: &mut [u8]) -> i32 {
    let len = match cmd {
        0x0100 => 24,
        0x0101 => 40,
        0x0102 | 0x0107 | 0x0106 => 32,
        0x0103 | 0x0104 => 48,
        0x0105 => 56,
        _ => return -1,
    };
    if buf.len() < len {
        return -1;
    }
    for x in &mut buf[..len] {
        *x = 0;
    }
    put32(buf, 0, cmd);
    match cmd {
        0x0100 => {}
        0x0101 => {
            put32(buf, 24, a);
            put32(buf, 28, b_);
            put32(buf, 32, c);
            put32(buf, 36, d);
        }
        0x0102 | 0x0107 => put32(buf, 24, a),
        0x0103 => {
            put32(buf, 32, c);
            put32(buf, 36, d);
            put32(buf, 40, a);
            put32(buf, 44, b_);
        }
        0x0104 => {
            put32(buf, 32, b_);
            put32(buf, 36, c);
            put32(buf, 40, a);
        }
        0x0105 => {
            put32(buf, 32, b_);
            put32(buf, 36, c);
            buf[40..48].copy_from_slice(&(d as u64).to_le_bytes());
            put32(buf, 48, a);
        }
        0x0106 => {
            put32(buf, 24, a);
            put32(buf, 28, b_);
        }
        _ => unreachable!(),
    }
    len as i32
}

pub fn wrap_vgpu_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let mut xs = (seed as u64)
        .wrapping_mul(2654435761)
        .wrapping_add(seed2 as u64)
        .wrapping_add(1);
    let mut fnv: u64 = 1469598103934665603;
    let fold = |v: u64, fnv: &mut u64| {
        for i in 0..8 {
            *fnv ^= (v >> (i * 8)) & 0xff;
            *fnv = fnv.wrapping_mul(1099511628211);
        }
    };
    let mut nops = (nops_i & 0x3ff) as i32;
    if nops < 1 {
        nops = 1;
    }
    let fmts = [
        0x34325258u32,
        0x34325241,
        0x34324258,
        0x34324241,
        0,
        0xdeadbeef,
    ];
    let cmds = [
        0x0100u32, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x9999,
    ];
    for _ in 0..nops {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let w = (r % 9000) as u32;
        let h = ((r >> 16) % 9000) as u32;
        let bpp = ((r >> 32) % 40) as u32;
        let flags = ((r >> 40) & 3) as u32;
        let (e, pitch, size) = dumb_layout(w, h, bpp, flags);
        fold(e as i64 as u64, &mut fnv);
        fold(pitch as u64, &mut fnv);
        fold(size, &mut fnv);
        fold(fmt_map(fmts[(r % 6) as usize]) as i64 as u64, &mut fnv);
        let mut buf = [0xaau8; 64];
        let n = vgpu_encode(
            cmds[((r >> 8) % 9) as usize],
            r as u32,
            (r >> 16) as u32,
            (r >> 32) as u32,
            (r >> 48) as u32,
            &mut buf,
        );
        fold(n as i64 as u64, &mut fnv);
        if n > 0 {
            for &byte in &buf[..n as usize] {
                fold(byte as u64, &mut fnv);
            }
        }
    }
    fnv
}
