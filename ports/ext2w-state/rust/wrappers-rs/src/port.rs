//! Rust mirror of ext2w_state.c + wrappers.c digest harness.

#[derive(Default)]
struct State {
    mounted: bool,
    fs_dirty: bool,
    s_state: u16,
    flushes: u64,
}
impl State {
    fn open(&mut self) -> bool {
        if self.mounted || self.s_state != 1 {
            return false;
        }
        self.s_state = 0;
        self.mounted = true;
        self.fs_dirty = false;
        true
    }
    fn mutate(&mut self) {
        if self.mounted {
            self.fs_dirty = true;
            self.s_state = 0;
        }
    }
    fn sync(&mut self, wrote: bool, flush_ok: bool) -> bool {
        if !self.mounted {
            return false;
        }
        if wrote || self.fs_dirty {
            self.flushes += 1;
            if !flush_ok {
                return false;
            }
        }
        true
    }
    fn close(&mut self, flush_ok: bool) -> bool {
        if !self.mounted || !self.sync(false, flush_ok) {
            return false;
        }
        self.flushes += 1;
        if !flush_ok {
            return false;
        }
        self.s_state = 1;
        self.fs_dirty = false;
        self.mounted = false;
        true
    }
}
fn bounce(disk: &mut [u8; 2048], off: u64, buf: &[u8], read_fails: bool) -> bool {
    if off.checked_add(buf.len() as u64).is_none_or(|e| e > 2048) {
        return false;
    }
    let mut done = 0usize;
    while done < buf.len() {
        let pos = off as usize + done;
        let lba = pos / 512;
        let insec = pos % 512;
        let take = (512 - insec).min(buf.len() - done);
        let mut sec = [0u8; 512];
        if insec != 0 || take != 512 {
            if read_fails {
                return false;
            }
            sec.copy_from_slice(&disk[lba * 512..lba * 512 + 512]);
        }
        sec[insec..insec + take].copy_from_slice(&buf[done..done + take]);
        disk[lba * 512..lba * 512 + 512].copy_from_slice(&sec);
        done += take;
    }
    true
}
pub fn wrap_ext2w_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let nops = (nops_i.unsigned_abs() % 400) + 1;
    let mut xs = (seed as u64).wrapping_mul(0x9e3779b97f4a7c15)
        ^ (seed2 as u64).wrapping_mul(0xbf58476d1ce4e5b9)
        ^ 0x2545f4914f6cdd1d;
    if xs == 0 {
        xs = 1;
    }
    let mut fnv = 1469598103934665603u64;
    let mut xnext = move || {
        xs ^= xs << 13;
        xs ^= xs >> 7;
        xs ^= xs << 17;
        xs
    };
    let fold = |v: u64, fnv: &mut u64| {
        for i in 0..8 {
            *fnv ^= (v >> (i * 8)) as u8 as u64;
            *fnv = fnv.wrapping_mul(1099511628211);
        }
    };
    let mut st = State {
        s_state: 1,
        ..Default::default()
    };
    let mut disk = [0xA5u8; 2048];
    for _ in 0..nops {
        let op = xnext() % 6;
        let r: i64 = match op {
            0 => st.open() as i64,
            1 => {
                st.mutate();
                st.fs_dirty as i64
            }
            2 => {
                let (w, f) = (xnext() & 1 == 1, xnext() & 1 == 1);
                st.sync(w, f) as i64
            }
            3 => st.close(xnext() & 1 == 1) as i64,
            4 => {
                if !st.mounted {
                    st.s_state = 1;
                }
                st.s_state as i64
            }
            _ => {
                let off = xnext() % 2200;
                let len = (xnext() % 700) as usize;
                let mut buf = vec![0u8; len];
                for b in buf.iter_mut() {
                    *b = xnext() as u8;
                }
                let rf = xnext() % 8 == 0;
                let r = bounce(&mut disk, off, &buf, rf) as i64;
                let mut j = 0;
                while j < 2048 {
                    fold(disk[j] as u64, &mut fnv);
                    j += 97;
                }
                r
            }
        };
        fold((r + 2) as u64, &mut fnv);
        fold(st.s_state as u64, &mut fnv);
        fold(st.mounted as u64, &mut fnv);
        fold(st.fs_dirty as u64, &mut fnv);
        fold(st.flushes, &mut fnv);
    }
    fnv
}
