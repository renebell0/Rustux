//! Rust port of the futex hash+queue+wake core extraction.

pub const JHASH_INITVAL: u32 = 0xdeadbeef;
pub const MAX_RT_PRIO: i32 = 100;
pub const FUTEX_NUMBUCKETS: usize = 16;

macro_rules! jhash_mix {
    ($a:ident, $b:ident, $c:ident) => {{
        $a = $a.wrapping_sub($c);
        $a ^= ($c << 4) | ($c >> 28);
        $c = $c.wrapping_add($b);
        $b = $b.wrapping_sub($a);
        $b ^= ($a << 6) | ($a >> 26);
        $a = $a.wrapping_add($c);
        $c = $c.wrapping_sub($b);
        $c ^= ($b << 8) | ($b >> 24);
        $b = $b.wrapping_add($a);
        $a = $a.wrapping_sub($c);
        $a ^= ($c << 16) | ($c >> 16);
        $c = $c.wrapping_add($b);
        $b = $b.wrapping_sub($a);
        $b ^= ($a << 19) | ($a >> 13);
        $a = $a.wrapping_add($c);
        $c = $c.wrapping_sub($b);
        $c ^= ($b << 4) | ($b >> 28);
        $b = $b.wrapping_add($a);
    }};
}

macro_rules! jhash_final {
    ($a:ident, $b:ident, $c:ident) => {{
        $c ^= $b;
        $c = $c.wrapping_sub(($b << 14) | ($b >> 18));
        $a ^= $c;
        $a = $a.wrapping_sub(($c << 11) | ($c >> 21));
        $b ^= $a;
        $b = $b.wrapping_sub(($a << 25) | ($a >> 7));
        $c ^= $b;
        $c = $c.wrapping_sub(($b << 16) | ($b >> 16));
        $a ^= $c;
        $a = $a.wrapping_sub(($c << 4) | ($c >> 28));
        $b ^= $a;
        $b = $b.wrapping_sub(($a << 14) | ($a >> 18));
        $c ^= $b;
        $c = $c.wrapping_sub(($b << 24) | ($b >> 8));
    }};
}

pub fn jhash2(k: &[u32], mut length: u32, initval: u32) -> u32 {
    let mut a = JHASH_INITVAL
        .wrapping_add(length << 2)
        .wrapping_add(initval);
    let mut b = a;
    let mut c = a;
    let mut i = 0usize;

    while length > 3 {
        a = a.wrapping_add(k[i]);
        b = b.wrapping_add(k[i + 1]);
        c = c.wrapping_add(k[i + 2]);
        jhash_mix!(a, b, c);
        length -= 3;
        i += 3;
    }

    match length {
        3 => {
            c = c.wrapping_add(k[i + 2]);
            b = b.wrapping_add(k[i + 1]);
            a = a.wrapping_add(k[i]);
            jhash_final!(a, b, c);
        }
        2 => {
            b = b.wrapping_add(k[i + 1]);
            a = a.wrapping_add(k[i]);
            jhash_final!(a, b, c);
        }
        1 => {
            a = a.wrapping_add(k[i]);
            jhash_final!(a, b, c);
        }
        _ => {}
    }
    c
}

#[derive(Clone, Copy, PartialEq)]
pub struct FutexKey {
    pub word: u64,
    pub offset: u32,
}

pub fn futex_key_hash(key: &FutexKey) -> usize {
    // harness layout: u32[0..1] = word lo/hi, initval = offset; length 2
    let k = [key.word as u32, (key.word >> 32) as u32];
    let hash = jhash2(&k, 2, key.offset);
    (hash as usize) & (FUTEX_NUMBUCKETS - 1)
}

// plist model: per-bucket Vec of entries kept sorted ascending by prio,
// FIFO within equal prio (insert after all equals — i.e. before first
// entry with strictly greater prio).
#[derive(Clone)]
pub struct PlistEntry {
    pub prio: i32,
    pub task_id: usize,
}

pub struct Bucket {
    pub chain: Vec<PlistEntry>,
    pub waiters: i32,
}

pub struct FutexWorld {
    pub buckets: Vec<Bucket>,
    // q states indexed by task: (queued, woken, normal_prio, key, lock_ptr)
    pub q_prio: Vec<i32>,
    pub q_key: Vec<Option<FutexKey>>,
    pub q_lock: Vec<bool>,
    pub q_woken: Vec<bool>,
}

impl FutexWorld {
    pub fn new(nproc: usize) -> Self {
        FutexWorld {
            buckets: (0..FUTEX_NUMBUCKETS)
                .map(|_| Bucket {
                    chain: Vec::new(),
                    waiters: 0,
                })
                .collect(),
            q_prio: vec![100; nproc],
            q_key: vec![None; nproc],
            q_lock: vec![false; nproc],
            q_woken: vec![false; nproc],
        }
    }

    pub fn queue(&mut self, task: usize, key: FutexKey) {
        let prio = if self.q_prio[task] < MAX_RT_PRIO {
            self.q_prio[task]
        } else {
            MAX_RT_PRIO
        };
        let b = futex_key_hash(&key);
        let bucket = &mut self.buckets[b];
        bucket.waiters += 1;
        self.q_lock[task] = true;
        // plist_add: insert before first entry with prio > ours
        let pos = bucket
            .chain
            .iter()
            .position(|e| e.prio > prio)
            .unwrap_or(bucket.chain.len());
        bucket.chain.insert(
            pos,
            PlistEntry {
                prio,
                task_id: task,
            },
        );
        self.q_key[task] = Some(key);
    }

    pub fn unqueue(&mut self, task: usize) -> bool {
        if !self.q_lock[task] {
            return false;
        }
        let key = self.q_key[task].unwrap();
        let b = futex_key_hash(&key);
        let bucket = &mut self.buckets[b];
        if let Some(pos) = bucket.chain.iter().position(|e| e.task_id == task) {
            bucket.chain.remove(pos);
            bucket.waiters -= 1;
            true
        } else {
            false
        }
    }

    pub fn wake_mark(&mut self, task: usize) {
        self.unqueue(task);
        self.q_lock[task] = false;
        self.q_woken[task] = true;
    }

    pub fn wake_scan(&mut self, key: &FutexKey, nr: usize) -> usize {
        let b = futex_key_hash(key);
        let bucket = &self.buckets[b];
        // collect matching in plist order — key match by identity fields
        let mut hits: Vec<usize> = Vec::new();
        for e in &bucket.chain {
            if hits.len() >= nr || hits.len() >= 64 {
                break;
            }
            if let Some(k) = self.q_key[e.task_id] {
                if k == *key && self.q_lock[e.task_id] {
                    hits.push(e.task_id);
                }
            }
        }
        let woken = hits.len();
        for t in hits {
            self.wake_mark(t);
        }
        woken
    }
}
