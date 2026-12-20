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

// ---- DRM master/auth + per-file handles (run-661) ----
// Mirrors klib::drm_auth / the wrappers.c transcription.
const EINVAL_: i32 = -22;
const EACCES_: i32 = -13;
const EBUSY_: i32 = -16;
const MAXF: usize = 32;
const MAXH: usize = 16;

#[derive(Clone, Copy)]
struct DFile {
    live: bool,
    render: bool,
    is_master: bool,
    was_master: bool,
    auth: bool,
    group: u32,
    magic: u32,
    magic_live: bool,
    tgid: u64,
    handles: [u8; MAXH],
    prime: [u8; MAXH],
}
const DF_EMPTY: DFile = DFile {
    live: false,
    render: false,
    is_master: false,
    was_master: false,
    auth: false,
    group: 0,
    magic: 0,
    magic_live: false,
    tgid: 0,
    handles: [0; MAXH],
    prime: [0; MAXH],
};

struct Auth {
    files: [DFile; MAXF],
    cur_group: u32,
    next_group: u32,
}

impl Auth {
    fn is_cur(&self, i: usize) -> bool {
        let f = &self.files[i];
        f.live && f.is_master && f.group != 0 && f.group == self.cur_group
    }
    fn open(&mut self, render: bool, tgid: u64, cap: bool) -> i32 {
        let Some(i) = self.files.iter().position(|f| !f.live) else {
            return -12;
        };
        let mut f = DFile {
            live: true,
            render,
            auth: cap,
            tgid,
            ..DF_EMPTY
        };
        if !render {
            if self.cur_group == 0 {
                f.group = self.next_group;
                self.next_group += 1;
                f.is_master = true;
                f.was_master = true;
                f.auth = true;
                self.cur_group = f.group;
            } else {
                f.group = self.cur_group;
            }
        }
        self.files[i] = f;
        i as i32
    }
    fn close(&mut self, i: usize) -> i32 {
        if !self.files[i].live {
            return 0;
        }
        if self.is_cur(i) {
            self.cur_group = 0;
        }
        let held: i32 = self.files[i].handles.iter().map(|&h| h as i32).sum();
        self.files[i] = DF_EMPTY;
        held
    }
    fn getmagic(&mut self, i: usize) -> i32 {
        let f = self.files[i];
        if !f.live || f.group == 0 {
            return EINVAL_;
        }
        if f.magic != 0 {
            return f.magic as i32;
        }
        let mut m = 1u32;
        while self
            .files
            .iter()
            .any(|x| x.live && x.group == f.group && x.magic == m)
        {
            m += 1;
        }
        self.files[i].magic = m;
        self.files[i].magic_live = true;
        m as i32
    }
    fn authmagic(&mut self, i: usize, magic: u32) -> i32 {
        let g = self.files[i].group;
        if g == 0 || magic == 0 {
            return EINVAL_;
        }
        let Some(j) = self
            .files
            .iter()
            .position(|x| x.live && x.group == g && x.magic == magic && x.magic_live)
        else {
            return EINVAL_;
        };
        self.files[j].auth = true;
        self.files[j].magic_live = false;
        0
    }
    fn check_perm(&self, i: usize, tgid: u64, cap: bool) -> i32 {
        if self.files[i].was_master && self.files[i].tgid == tgid {
            return 0;
        }
        if cap { 0 } else { EACCES_ }
    }
    fn setmaster(&mut self, i: usize, tgid: u64, cap: bool) -> i32 {
        let e = self.check_perm(i, tgid, cap);
        if e != 0 {
            return e;
        }
        if self.is_cur(i) {
            return 0;
        }
        if self.cur_group != 0 {
            return EBUSY_;
        }
        if self.files[i].group == 0 {
            return EINVAL_;
        }
        if !self.files[i].is_master {
            self.files[i].group = self.next_group;
            self.next_group += 1;
            self.files[i].is_master = true;
            self.files[i].auth = true;
            self.files[i].magic = 0;
            self.files[i].magic_live = false;
        }
        self.files[i].was_master = true;
        self.cur_group = self.files[i].group;
        0
    }
    fn dropmaster(&mut self, i: usize, tgid: u64, cap: bool) -> i32 {
        let e = self.check_perm(i, tgid, cap);
        if e != 0 {
            return e;
        }
        if !self.is_cur(i) || self.cur_group == 0 {
            return EINVAL_;
        }
        self.cur_group = 0;
        0
    }
    fn hcreate(&mut self, i: usize, obj: u8) -> i32 {
        let Some(j) = self.files[i].handles.iter().position(|&h| h == 0) else {
            return -12;
        };
        self.files[i].handles[j] = obj + 1;
        j as i32 + 1
    }
    fn hlookup(&self, i: usize, h: u32) -> i32 {
        if h == 0 || h as usize > MAXH {
            return -1;
        }
        match self.files[i].handles[(h - 1) as usize] {
            0 => -1,
            v => (v - 1) as i32,
        }
    }
    fn hdelete(&mut self, i: usize, h: u32) -> i32 {
        let o = self.hlookup(i, h);
        if o < 0 {
            return EINVAL_;
        }
        self.files[i].handles[(h - 1) as usize] = 0;
        self.files[i].prime[(h - 1) as usize] = 0;
        o
    }
    fn padd(&mut self, i: usize, obj: u8, h: u32) -> i32 {
        if self.hlookup(i, h) != obj as i32 {
            return EINVAL_;
        }
        self.files[i].prime[(h - 1) as usize] = obj + 1;
        0
    }
    fn plookup_obj(&self, i: usize, obj: u8) -> i32 {
        for j in 0..MAXH {
            if self.files[i].handles[j] == obj + 1 && self.files[i].prime[j] == obj + 1 {
                return j as i32 + 1;
            }
        }
        -1
    }
    fn plookup_handle(&self, i: usize, h: u32) -> i32 {
        if h == 0 || h as usize > MAXH {
            return -1;
        }
        match self.files[i].prime[(h - 1) as usize] {
            0 => -1,
            v => (v - 1) as i32,
        }
    }
}

fn permit_(fl: u32, auth: bool, cur: bool, render: bool, cap: bool) -> i32 {
    if fl & 4 != 0 && !cap {
        return EACCES_;
    }
    if fl & 1 != 0 && !render && !auth {
        return EACCES_;
    }
    if fl & 2 != 0 && !cur {
        return EACCES_;
    }
    if fl & 32 == 0 && render {
        return EACCES_;
    }
    0
}

pub fn wrap_drm_auth_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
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
    let mut a = Auth {
        files: [DF_EMPTY; MAXF],
        cur_group: 0,
        next_group: 1,
    };
    let flagtab = [0u32, 1, 2, 4, 32, 34, 33];
    for _ in 0..nops {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let op = (r % 10) as i32;
        let idx = ((r >> 8) % 8) as usize;
        let render = (r >> 16) & 1 != 0;
        let tgid = 10 + ((r >> 20) % 4);
        let cap = (r >> 24).is_multiple_of(3);
        let magic = ((r >> 28) % 4) as u32;
        let obj = ((r >> 32) % 16) as u8;
        let handle = 1 + ((r >> 36) % 18) as u32;
        let fl = flagtab[((r >> 40) % 7) as usize];
        let res = if op == 0 {
            a.open(render, tgid, cap)
        } else if !a.files[idx].live {
            -999
        } else {
            match op {
                1 => a.close(idx),
                2 => a.getmagic(idx),
                3 => a.authmagic(idx, magic),
                4 => a.setmaster(idx, tgid, cap),
                5 => a.dropmaster(idx, tgid, cap),
                6 => a.hcreate(idx, obj),
                7 => a.hdelete(idx, handle),
                8 => a.hlookup(idx, handle),
                _ => permit_(
                    fl,
                    a.files[idx].auth,
                    a.is_cur(idx),
                    a.files[idx].render,
                    cap,
                ),
            }
        };
        fold(res as i64 as u64, &mut fnv);
        fold(a.cur_group as u64, &mut fnv);
        fold(
            if a.files[idx].live {
                (a.is_cur(idx) as u64) * 2 + a.files[idx].auth as u64
            } else {
                9
            },
            &mut fnv,
        );
    }
    fnv
}

pub fn wrap_prime_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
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
    let mut a = Auth {
        files: [DF_EMPTY; MAXF],
        cur_group: 0,
        next_group: 1,
    };
    for _ in 0..nops {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let op = (r % 8) as i32;
        let idx = ((r >> 8) % 8) as usize;
        let obj = ((r >> 32) % 16) as u8;
        let handle = 1 + ((r >> 36) % 18) as u32;
        let res = if op == 0 {
            a.open(false, 10 + ((r >> 20) % 4), true)
        } else if !a.files[idx].live {
            -999
        } else {
            let mut ao = obj;
            let mut ah = handle;
            if (r >> 48) & 1 != 0
                && let Some(j) = a.files[idx]
                    .handles
                    .iter()
                    .take(MAXH)
                    .position(|&hv| hv != 0)
            {
                ah = j as u32 + 1;
                ao = a.files[idx].handles[j] - 1;
            }
            match op {
                1 => a.close(idx),
                2 => a.hcreate(idx, obj),
                3 => a.hdelete(idx, handle),
                4 => a.padd(idx, ao, ah),
                5 => a.plookup_obj(idx, ao),
                6 => a.plookup_handle(idx, ah),
                _ => a.hlookup(idx, handle),
            }
        };
        fold(res as i64 as u64, &mut fnv);
        let mut ps = 0u64;
        for &pv in a.files[idx].prime.iter().take(MAXH) {
            ps = ps.wrapping_mul(31).wrapping_add(pv as u64);
        }
        fold(ps, &mut fnv);
    }
    fnv
}
