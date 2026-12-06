pub mod port;

use port::{Rwsem, RTASKS, WAITING_FOR_READ};

struct H {
    h: u64,
}
impl H {
    fn new() -> Self {
        H {
            h: 1469598103934665603,
        }
    }
    fn mix(&mut self, x: u64) {
        for i in 0..8 {
            self.h ^= (x >> (i * 8)) & 0xff;
            self.h = self.h.wrapping_mul(1099511628211);
        }
    }
}

struct World {
    rdcount: [i32; RTASKS + 1],
    wrowner: usize,
}

fn digest_state(h: &mut H, rs: &Rwsem, w: &World) {
    h.mix(rs.count as u64);
    h.mix(rs.reader_owned_hint as u64);
    h.mix(rs.first_waiter as u64);
    let mut nq = 0u64;
    if rs.first_waiter != 0 {
        let start = rs.first_waiter - 1;
        let mut p = start;
        loop {
            h.mix((p + 1) as u64);
            h.mix(rs.w[p].wtype as u64);
            h.mix(rs.w[p].handoff_set as u64);
            nq += 1;
            p = rs.w[p].next;
            if p == start || nq >= 10 {
                break;
            }
        }
    }
    h.mix(nq);
    for t in 1..=RTASKS {
        h.mix(rs.blocked[t] as u64);
        h.mix(w.rdcount[t] as u64);
    }
    h.mix(w.wrowner as u64);
    h.mix(rs.jiffies as u64);
}

fn grant_readers(rs: &Rwsem, w: &mut World) {
    for i in 0..rs.nwq {
        let wt = rs.wq[i];
        if (1..=RTASKS).contains(&wt) && rs.w[wt - 1].wtype == WAITING_FOR_READ {
            w.rdcount[wt] += 1;
        }
    }
}

fn op_rdlock(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    if rs.blocked[t] != 0 {
        h.mix(0x95);
        h.mix(t as u64);
        digest_state(h, rs, w);
        return;
    }
    let r = rs.down_read(t);
    if r == 1 {
        w.rdcount[t] += 1;
    }
    h.mix(0x10);
    h.mix(t as u64);
    h.mix(r as u64);
    digest_state(h, rs, w);
}
fn op_wrlock(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    if w.wrowner == t || rs.blocked[t] != 0 {
        h.mix(0x99);
        h.mix(t as u64);
        digest_state(h, rs, w);
        return;
    }
    let r = rs.down_write(t);
    if r == 1 {
        w.wrowner = t;
    }
    h.mix(0x20);
    h.mix(t as u64);
    h.mix(r as u64);
    digest_state(h, rs, w);
}
fn op_upread(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    if w.rdcount[t] <= 0 {
        h.mix(0x98);
        digest_state(h, rs, w);
        return;
    }
    w.rdcount[t] -= 1;
    let r = rs.up_read();
    h.mix(0x30);
    h.mix(t as u64);
    h.mix(r as u64);
    digest_state(h, rs, w);
    grant_readers(rs, w);
}
fn op_upwrite(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    if w.wrowner != t {
        h.mix(0x97);
        digest_state(h, rs, w);
        return;
    }
    w.wrowner = 0;
    let r = rs.up_write();
    h.mix(0x40);
    h.mix(t as u64);
    h.mix(r as u64);
    digest_state(h, rs, w);
    grant_readers(rs, w);
}
fn op_downgrade(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    if w.wrowner != t {
        h.mix(0x96);
        digest_state(h, rs, w);
        return;
    }
    w.wrowner = 0;
    w.rdcount[t] += 1;
    rs.downgrade_write();
    h.mix(0x50);
    h.mix(t as u64);
    digest_state(h, rs, w);
    grant_readers(rs, w);
}
fn op_wrwake(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    let r = rs.wr_wake_iter(t);
    if r == 1 {
        w.wrowner = t;
    }
    h.mix(0x60);
    h.mix(t as u64);
    h.mix(if r < 0 { 99 } else { r as u64 });
    digest_state(h, rs, w);
}
fn op_tick(h: &mut H, rs: &mut Rwsem, w: &mut World, n: i64) {
    rs.jiffies += n;
    h.mix(0x70);
    h.mix(n as u64);
    digest_state(h, rs, w);
}
fn op_rt(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    rs.rt_task[t] = if rs.rt_task[t] != 0 { 0 } else { 1 };
    h.mix(0x80);
    h.mix(t as u64);
    digest_state(h, rs, w);
}
fn op_abort(h: &mut H, rs: &mut Rwsem, w: &mut World, t: usize) {
    let wi = t - 1;
    let mut r = -1;
    if rs.blocked[t] != 0 {
        r = 0;
        rs.del_wake_waiter(wi);
        rs.blocked[t] = 0;
    }
    h.mix(0x90);
    h.mix(t as u64);
    h.mix(if r < 0 { 99 } else { r as u64 });
    digest_state(h, rs, w);
}

macro_rules! scenario {
    ($name:ident, $body:expr) => {
        pub fn $name() -> u64 {
            let mut h = H::new();
            let mut rs = Rwsem::new();
            let mut w = World {
                rdcount: [0; RTASKS + 1],
                wrowner: 0,
            };
            h.mix(0xdead0000);
            let f: fn(&mut H, &mut Rwsem, &mut World) = $body;
            f(&mut h, &mut rs, &mut w);
            h.h
        }
    };
}

scenario!(rdmulti, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_rdlock(h, rs, w, 3);
    op_upread(h, rs, w, 1);
    op_upread(h, rs, w, 2);
    op_upread(h, rs, w, 3);
});
scenario!(wrexcl, |h, rs, w| {
    op_wrlock(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_upwrite(h, rs, w, 1);
    op_upread(h, rs, w, 2);
});
scenario!(phasefair, |h, rs, w| {
    op_wrlock(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_rdlock(h, rs, w, 3);
    op_wrlock(h, rs, w, 4);
    op_rdlock(h, rs, w, 5);
    op_upwrite(h, rs, w, 1);
    op_upread(h, rs, w, 2);
    op_upread(h, rs, w, 3);
    op_upread(h, rs, w, 5);
    op_wrwake(h, rs, w, 4);
    op_upwrite(h, rs, w, 4);
});
scenario!(rdstream, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_wrlock(h, rs, w, 2);
    op_rdlock(h, rs, w, 3);
    op_rdlock(h, rs, w, 4);
    op_upread(h, rs, w, 1);
    op_upread(h, rs, w, 3);
    op_upread(h, rs, w, 4);
    op_wrwake(h, rs, w, 2);
    op_upwrite(h, rs, w, 2);
});
scenario!(handoffdemand, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_wrlock(h, rs, w, 2);
    op_rdlock(h, rs, w, 3);
    op_tick(h, rs, w, 5);
    op_wrwake(h, rs, w, 2);
    op_rdlock(h, rs, w, 4);
    op_upread(h, rs, w, 1);
    op_upread(h, rs, w, 3);
    op_wrwake(h, rs, w, 2);
    op_upwrite(h, rs, w, 2);
    op_upread(h, rs, w, 4);
});
scenario!(handoffhonor, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_wrlock(h, rs, w, 2);
    op_wrlock(h, rs, w, 3);
    op_tick(h, rs, w, 5);
    op_wrwake(h, rs, w, 2);
    op_upread(h, rs, w, 1);
    op_wrwake(h, rs, w, 3);
    op_wrwake(h, rs, w, 2);
    op_upwrite(h, rs, w, 2);
    op_wrwake(h, rs, w, 3);
    op_upwrite(h, rs, w, 3);
});
scenario!(downgrade, |h, rs, w| {
    op_wrlock(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_rdlock(h, rs, w, 3);
    op_downgrade(h, rs, w, 1);
    op_upread(h, rs, w, 1);
    op_upread(h, rs, w, 2);
    op_upread(h, rs, w, 3);
});
scenario!(wrsteal, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_upread(h, rs, w, 1);
    op_upread(h, rs, w, 2);
    op_wrlock(h, rs, w, 3);
    op_upwrite(h, rs, w, 3);
});
scenario!(abortwr, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_wrlock(h, rs, w, 2);
    op_wrlock(h, rs, w, 3);
    op_abort(h, rs, w, 3);
    op_upread(h, rs, w, 1);
    op_wrwake(h, rs, w, 2);
    op_upwrite(h, rs, w, 2);
});
scenario!(abortrd, |h, rs, w| {
    op_wrlock(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_rdlock(h, rs, w, 3);
    op_abort(h, rs, w, 2);
    op_upwrite(h, rs, w, 1);
    op_upread(h, rs, w, 3);
});
scenario!(emptyqread, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_upread(h, rs, w, 1);
    op_wrlock(h, rs, w, 1);
    op_upwrite(h, rs, w, 1);
    op_rdlock(h, rs, w, 2);
    op_upread(h, rs, w, 2);
});
scenario!(rtwriter, |h, rs, w| {
    op_rdlock(h, rs, w, 1);
    op_rt(h, rs, w, 2);
    op_wrlock(h, rs, w, 2);
    op_wrwake(h, rs, w, 2);
    op_upread(h, rs, w, 1);
    op_wrwake(h, rs, w, 2);
    op_upwrite(h, rs, w, 2);
});
scenario!(fuzz, |h, rs, w| {
    let mut xs: u64 = 0x9e3779b97f4a7c15;
    for _ in 0..400 {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let t = 1 + (r % 5) as usize;
        match (r >> 8) % 8 {
            0 | 1 => op_rdlock(h, rs, w, t),
            2 => op_wrlock(h, rs, w, t),
            3 => op_upread(h, rs, w, t),
            4 => op_upwrite(h, rs, w, t),
            5 => op_wrwake(h, rs, w, t),
            6 => op_tick(h, rs, w, (1 + (r >> 16) % 6) as i64),
            _ => op_abort(h, rs, w, t),
        }
    }
});

fn fuzz_one(seed: u64, nops: usize) -> u64 {
    let mut h = H::new();
    let mut rs = Rwsem::new();
    let mut w = World {
        rdcount: [0; RTASKS + 1],
        wrowner: 0,
    };
    h.mix(0xdead0000);
    let mut xs: u64 = if seed != 0 { seed } else { 1 };
    for _ in 0..nops {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        let r = xs;
        let t = 1 + (r % 5) as usize;
        match (r >> 8) % 8 {
            0 | 1 => op_rdlock(&mut h, &mut rs, &mut w, t),
            2 => op_wrlock(&mut h, &mut rs, &mut w, t),
            3 => op_upread(&mut h, &mut rs, &mut w, t),
            4 => op_upwrite(&mut h, &mut rs, &mut w, t),
            5 => op_wrwake(&mut h, &mut rs, &mut w, t),
            6 => op_tick(&mut h, &mut rs, &mut w, (1 + (r >> 16) % 6) as i64),
            _ => op_abort(&mut h, &mut rs, &mut w, t),
        }
    }
    h.h
}

#[no_mangle]
pub extern "C" fn wrap_rwsem_directed(_seed: i64, _nops_i: i64, seed2: i64) -> u64 {
    let fns: [fn() -> u64; 13] = [
        rdmulti,
        wrexcl,
        phasefair,
        rdstream,
        handoffdemand,
        handoffhonor,
        downgrade,
        wrsteal,
        abortwr,
        abortrd,
        emptyqread,
        rtwriter,
        fuzz,
    ];
    let n = fns.len() as i64;
    let mut i = seed2 % n;
    if i < 0 {
        i += n;
    }
    fns[i as usize]()
}

#[no_mangle]
pub extern "C" fn wrap_rwsem_fuzz(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let n1 = ((nops_i & 0xff) + 40) as usize;
    let n2 = (((nops_i >> 8) & 0xff) + 40) as usize;
    let a = fuzz_one(seed as u64, n1);
    let b = fuzz_one(seed2 as u64, n2);
    a ^ (b.wrapping_mul(0x9E3779B97F4A7C15))
}
