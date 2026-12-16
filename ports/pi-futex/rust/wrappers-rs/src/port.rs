//! Rust translation of ports/pi-futex/pi_chain.c + the
//! wrappers.c digest harness. Mirrors klib/src/pi_chain.rs.

pub const FUTEX_WAITERS: u32 = 0x8000_0000;
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
pub const PI_MAX_DEPTH: u32 = 32;
pub const PI_OK: u64 = 0;
pub const PI_DEADLOCK: u64 = 1;
pub const PI_CYCLE: u64 = 2;
pub const PI_TOO_DEEP: u64 = 3;
pub const PI_WORD_ACQUIRE: u64 = 0;
pub const PI_WORD_SELF: u64 = 1;
pub const PI_WORD_CONTENDED: u64 = 2;
pub const ROBUST_NONE: u64 = 0;
pub const ROBUST_MARK: u64 = 1;
pub const ROBUST_WAKE_ONLY: u64 = 2;

pub fn pi_word_decide(word: u32, self_tid: u32) -> (u64, u32) {
    let tid = word & FUTEX_TID_MASK;
    if tid == self_tid && tid != 0 {
        (PI_WORD_SELF, word)
    } else if tid == 0 {
        (PI_WORD_ACQUIRE, (word & FUTEX_OWNER_DIED) | self_tid)
    } else {
        (PI_WORD_CONTENDED, word | FUTEX_WAITERS)
    }
}

pub fn robust_death_decide(word: u32, dying_tid: u32, pi: bool, pending: bool) -> (u64, u32) {
    let owner = word & FUTEX_TID_MASK;
    if owner != dying_tid {
        if pending && !pi && (owner == 0 || word & FUTEX_WAITERS == 0) {
            (ROBUST_WAKE_ONLY, word)
        } else {
            (ROBUST_NONE, word)
        }
    } else {
        (ROBUST_MARK, (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED)
    }
}

pub fn pi_chain_walk(edges: &[(u64, u64)], start_owner: u64, self_pid: u64) -> (u64, u64, u32) {
    let mut visited = [0u64; (PI_MAX_DEPTH + 1) as usize];
    let mut nvisited = 0usize;
    let mut cur = start_owner;
    let mut depth = 0u32;
    loop {
        if cur == 0 {
            return (PI_OK, 0, depth);
        }
        if cur == self_pid {
            return (PI_DEADLOCK, cur, depth);
        }
        if visited[..nvisited].contains(&cur) {
            return (PI_CYCLE, cur, depth);
        }
        if depth >= PI_MAX_DEPTH {
            return (PI_TOO_DEEP, cur, depth);
        }
        visited[nvisited] = cur;
        nvisited += 1;
        match edges.iter().find(|&&(w, _)| w == cur) {
            Some(&(_, owner)) => {
                cur = owner;
                depth += 1;
            }
            None => return (PI_OK, cur, depth),
        }
    }
}

pub fn pi_boost_deadline(own_abs: u64, own_admitted: bool, donor_abs: u64) -> u64 {
    let own = if own_admitted { own_abs } else { 0 };
    if donor_abs == 0 {
        return own;
    }
    if own == 0 {
        return donor_abs;
    }
    if (donor_abs.wrapping_sub(own) as i64) < 0 {
        donor_abs
    } else {
        own
    }
}

struct Harness {
    xs: u64,
    fnv: u64,
}

impl Harness {
    fn xnext(&mut self) -> u64 {
        self.xs ^= self.xs << 13;
        self.xs ^= self.xs >> 7;
        self.xs ^= self.xs << 17;
        self.xs
    }
    fn fold_u64(&mut self, v: u64) {
        for i in 0..8 {
            self.fnv ^= (v >> (i * 8)) as u8 as u64;
            self.fnv = self.fnv.wrapping_mul(1099511628211);
        }
    }
}

pub fn wrap_pi_seq(seed: i64, nops_i: i64, seed2: i64) -> u64 {
    let nops = (nops_i.unsigned_abs() % 400) + 1;
    let mut h = Harness {
        xs: (seed as u64).wrapping_mul(0x9e3779b97f4a7c15)
            ^ (seed2 as u64).wrapping_mul(0xbf58476d1ce4e5b9)
            ^ 0x2545f4914f6cdd1d,
        fnv: 1469598103934665603,
    };
    if h.xs == 0 {
        h.xs = 1;
    }
    for _ in 0..nops {
        let op = h.xnext() % 4;
        if op == 0 {
            let mut edges = [(0u64, 0u64); 45];
            let (n, start, self_pid);
            if h.xnext().is_multiple_of(4) {
                n = (h.xnext() % 45) as usize;
                for (j, e) in edges.iter_mut().enumerate().take(n) {
                    *e = (100 + j as u64, 101 + j as u64);
                }
                start = 100;
                self_pid = 1 + h.xnext() % 12;
            } else {
                n = (h.xnext() % 20) as usize;
                for e in edges.iter_mut().take(n) {
                    *e = (1 + h.xnext() % 12, 1 + h.xnext() % 12);
                }
                start = h.xnext() % 14;
                self_pid = 1 + h.xnext() % 12;
            }
            let (v, term, depth) = pi_chain_walk(&edges[..n], start, self_pid);
            h.fold_u64(v);
            h.fold_u64(term);
            h.fold_u64(depth as u64);
        } else if op == 1 {
            let mut word = h.xnext() as u32;
            let self_tid = (h.xnext() % 16) as u32;
            if !h.xnext().is_multiple_of(2) {
                word = (word & !FUTEX_TID_MASK) | (h.xnext() % 16) as u32;
            }
            let (code, nw) = pi_word_decide(word, self_tid);
            h.fold_u64(code);
            h.fold_u64(nw as u64);
        } else if op == 2 {
            let mut own = h.xnext();
            let mut donor = h.xnext();
            if !h.xnext().is_multiple_of(3) {
                own %= 1_000_000;
            }
            if !h.xnext().is_multiple_of(3) {
                donor %= 1_000_000;
            }
            if h.xnext().is_multiple_of(5) {
                donor = 0;
            }
            let admitted = !h.xnext().is_multiple_of(2);
            h.fold_u64(pi_boost_deadline(own, admitted, donor));
        } else {
            let mut word = h.xnext() as u32;
            let dying = (h.xnext() % 16) as u32;
            if !h.xnext().is_multiple_of(2) {
                word = (word & !FUTEX_TID_MASK) | (h.xnext() % 16) as u32;
            }
            let pi = !h.xnext().is_multiple_of(2);
            let pending = !h.xnext().is_multiple_of(2);
            let (code, nw) = robust_death_decide(word, dying, pi, pending);
            h.fold_u64(code);
            h.fold_u64(nw as u64);
        }
    }
    h.fnv
}

pub fn wrap_pi_directed(seed: i64, _nops_i: i64, seed2: i64) -> u64 {
    let words: [u32; 9] = [
        0,
        FUTEX_OWNER_DIED,
        FUTEX_WAITERS,
        7,
        FUTEX_WAITERS | 7,
        9,
        FUTEX_OWNER_DIED | 9,
        FUTEX_TID_MASK,
        FUTEX_WAITERS | FUTEX_OWNER_DIED,
    ];
    let mut h = Harness {
        xs: (seed as u64) ^ (seed2 as u64) ^ 0x1234567,
        fnv: 1469598103934665603,
    };
    if h.xs == 0 {
        h.xs = 1;
    }
    for &w in &words {
        let (code, nw) = pi_word_decide(w, 7);
        h.fold_u64(code);
        h.fold_u64(nw as u64);
        let (code, nw) = pi_word_decide(w, 0);
        h.fold_u64(code);
        h.fold_u64(nw as u64);
    }
    let mut edges = [(0u64, 0u64); 40];
    for (j, e) in edges.iter_mut().enumerate() {
        *e = (100 + j as u64, 101 + j as u64);
    }
    for (n, start) in [(40usize, 100u64), (31, 100), (0, 0)] {
        let (v, term, depth) = pi_chain_walk(&edges[..n], start, 1);
        h.fold_u64(v);
        h.fold_u64(term);
        h.fold_u64(depth as u64);
    }
    edges[0] = (5, 5);
    let (v, term, depth) = pi_chain_walk(&edges[..1], 5, 1);
    h.fold_u64(v);
    h.fold_u64(term);
    h.fold_u64(depth as u64);
    h.fold_u64(pi_boost_deadline(100, true, 50));
    h.fold_u64(pi_boost_deadline(100, true, 150));
    h.fold_u64(pi_boost_deadline(100, false, 0));
    h.fold_u64(pi_boost_deadline(u64::MAX - 10, true, 5));
    for &w in &words {
        let (code, nw) = robust_death_decide(w, 7, false, false);
        h.fold_u64(code);
        h.fold_u64(nw as u64);
        let (code, nw) = robust_death_decide(w, 7, true, true);
        h.fold_u64(code);
        h.fold_u64(nw as u64);
        let (code, nw) = robust_death_decide(w, 0, false, true);
        h.fold_u64(code);
        h.fold_u64(nw as u64);
    }
    let x = h.xnext();
    h.fold_u64(x);
    h.fnv
}
