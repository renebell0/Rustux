//! Rust port of rwsem_core.c — count bit-layout state machine, phase-fair
//! reader batching, handoff demand/honor. Mirrors the C exactly.

pub const RWSEM_WRITER_LOCKED: i64 = 1;
pub const RWSEM_FLAG_WAITERS: i64 = 1 << 1;
pub const RWSEM_FLAG_HANDOFF: i64 = 1 << 2;
pub const RWSEM_FLAG_READFAIL: i64 = 1 << 63;
pub const RWSEM_READER_SHIFT: u32 = 8;
pub const RWSEM_READER_BIAS: i64 = 1 << RWSEM_READER_SHIFT;
pub const RWSEM_READER_MASK: i64 = !(RWSEM_READER_BIAS - 1);
pub const RWSEM_WRITER_MASK: i64 = RWSEM_WRITER_LOCKED;
pub const RWSEM_LOCK_MASK: i64 = RWSEM_WRITER_MASK | RWSEM_READER_MASK;
pub const RWSEM_READ_FAILED_MASK: i64 =
    RWSEM_WRITER_MASK | RWSEM_FLAG_WAITERS | RWSEM_FLAG_HANDOFF | RWSEM_FLAG_READFAIL;
pub const RWSEM_WAIT_TIMEOUT: i64 = 4;
pub const MAX_READERS_WAKEUP: i64 = 0x1000;

pub const WAITING_FOR_READ: i32 = 0;
pub const WAITING_FOR_WRITE: i32 = 1;
pub const WAKE_ANY: i32 = 0;
pub const WAKE_READ_OWNED: i32 = 1;
pub const WAKE_READERS: i32 = 2;
pub const RTASKS: usize = 6;

#[derive(Clone, Copy)]
pub struct Waiter {
    pub next: usize,
    pub prev: usize,
    pub wtype: i32,
    pub handoff_set: i32,
    pub timeout: i64,
    pub linked: bool,
}

pub struct Rwsem {
    pub count: i64,
    pub reader_owned_hint: i32,
    pub first_waiter: usize, // task id, 0 = none
    pub w: [Waiter; RTASKS],
    pub blocked: [i32; RTASKS + 1],
    pub rt_task: [i32; RTASKS + 1],
    pub jiffies: i64,
    // wake capture
    pub wq: [usize; RTASKS + 1],
    pub nwq: usize,
}

impl Default for Rwsem {
    fn default() -> Self {
        Self::new()
    }
}

impl Rwsem {
    pub fn new() -> Self {
        let mut w = [Waiter {
            next: 0,
            prev: 0,
            wtype: 0,
            handoff_set: 0,
            timeout: 0,
            linked: false,
        }; RTASKS];
        for (i, x) in w.iter_mut().enumerate() {
            x.next = i;
            x.prev = i;
        }
        Rwsem {
            count: 0,
            reader_owned_hint: 0,
            first_waiter: 0,
            w,
            blocked: [0; RTASKS + 1],
            rt_task: [0; RTASKS + 1],
            jiffies: 0,
            wq: [0; RTASKS + 1],
            nwq: 0,
        }
    }

    fn next_waiter(&self, wi: usize) -> usize {
        // wi is a slot index; returns slot index+1 as task-id style or 0
        let n = self.w[wi].next;
        if n + 1 == self.first_waiter || n == wi {
            0
        } else {
            n + 1
        }
    }

    fn del_waiter(&mut self, wi: usize) -> bool {
        if self.w[wi].next == wi {
            self.first_waiter = 0;
            self.w[wi].linked = false;
            return true;
        }
        if self.first_waiter == wi + 1 {
            self.first_waiter = self.w[wi].next + 1;
        }
        let nx = self.w[wi].next;
        let pv = self.w[wi].prev;
        self.w[pv].next = nx;
        self.w[nx].prev = pv;
        self.w[wi].next = wi;
        self.w[wi].prev = wi;
        self.w[wi].linked = false;
        false
    }

    pub fn mark_wake(&mut self, wake_type: i32) {
        let fw = self.first_waiter;
        if fw == 0 {
            self.nwq = 0;
            return;
        }
        let waiter = fw - 1;
        self.nwq = 0;

        if self.w[waiter].wtype == WAITING_FOR_WRITE {
            if wake_type == WAKE_ANY {
                self.wq[self.nwq] = fw;
                self.nwq += 1;
            }
            return;
        }

        if self.count < 0 {
            return;
        }

        let mut adjustment: i64 = 0;
        if wake_type != WAKE_READ_OWNED {
            adjustment = RWSEM_READER_BIAS;
            let oldcount = self.count;
            self.count += adjustment;
            if oldcount & RWSEM_WRITER_MASK != 0 {
                if self.jiffies > self.w[waiter].timeout {
                    if oldcount & RWSEM_FLAG_HANDOFF == 0 {
                        adjustment -= RWSEM_FLAG_HANDOFF;
                    }
                    self.w[waiter].handoff_set = 1;
                }
                self.count -= adjustment;
                return;
            }
            self.reader_owned_hint = 1;
        }

        // pass 1: collect all readers in queue
        let mut woken: i64 = 0;
        let mut wlist: Vec<usize> = Vec::new();
        let mut w = waiter;
        loop {
            let next = self.next_waiter(w);
            if self.w[w].wtype != WAITING_FOR_WRITE {
                woken += 1;
                wlist.push(w);
                if self.first_waiter == w + 1 {
                    self.first_waiter = next;
                }
                if self.w[w].next != w {
                    let nx = self.w[w].next;
                    let pv = self.w[w].prev;
                    self.w[pv].next = nx;
                    self.w[nx].prev = pv;
                }
                self.w[w].next = w;
                self.w[w].prev = w;
                self.w[w].linked = false;
            }
            if woken >= MAX_READERS_WAKEUP {
                break;
            }
            if next == 0 {
                break;
            }
            w = next - 1;
            if wlist.len() > RTASKS + 2 {
                break;
            }
        }

        adjustment = woken * RWSEM_READER_BIAS - adjustment;
        let oldcount = self.count;
        if self.first_waiter == 0 {
            adjustment -= RWSEM_FLAG_WAITERS;
            if oldcount & RWSEM_FLAG_HANDOFF != 0 {
                adjustment -= RWSEM_FLAG_HANDOFF;
            }
        } else if woken != 0 && oldcount & RWSEM_FLAG_HANDOFF != 0 {
            adjustment -= RWSEM_FLAG_HANDOFF;
        }
        if adjustment != 0 {
            self.count += adjustment;
        }

        // pass 2: complete grants
        for &wi in &wlist {
            self.wq[self.nwq] = wi + 1;
            self.nwq += 1;
            self.blocked[wi + 1] = 0;
        }
    }

    pub fn cond_wake_waiter(&mut self, count: i64) {
        if count & RWSEM_WRITER_MASK != 0 {
            return;
        }
        if self.first_waiter == 0 {
            return;
        }
        let wake_type = if count & RWSEM_READER_MASK != 0 {
            WAKE_READERS
        } else {
            WAKE_ANY
        };
        self.mark_wake(wake_type);
    }

    pub fn try_write_lock(&mut self, wi: usize) -> bool {
        let first = self.first_waiter;
        let count = self.count;
        let has_handoff = count & RWSEM_FLAG_HANDOFF != 0;
        let mut new = count;

        if has_handoff && first != 0 && self.w[first - 1].handoff_set != 0 && wi + 1 != first {
            return false;
        }

        if count & RWSEM_LOCK_MASK != 0 {
            if has_handoff || (self.rt_task[wi + 1] == 0 && self.jiffies <= self.w[wi].timeout) {
                return false;
            }
            new |= RWSEM_FLAG_HANDOFF;
        } else {
            new |= RWSEM_WRITER_LOCKED;
            new &= !RWSEM_FLAG_HANDOFF;
            if first != 0 && self.w[first - 1].next == first - 1 {
                new &= !RWSEM_FLAG_WAITERS;
            }
        }
        self.count = new;

        if new & RWSEM_FLAG_HANDOFF != 0 {
            if first != 0 {
                self.w[first - 1].handoff_set = 1;
            }
            return false;
        }

        self.del_waiter(wi);
        true
    }

    pub fn down_read(&mut self, curr: usize) -> i32 {
        self.count += RWSEM_READER_BIAS;
        if self.count & RWSEM_READ_FAILED_MASK == 0 {
            self.reader_owned_hint = 1;
            return 1;
        }
        let count = self.count;
        let rcnt = count >> RWSEM_READER_SHIFT;

        if self.reader_owned_hint != 0 && rcnt > 1 && count & RWSEM_WRITER_LOCKED == 0 {
            // queue below
        } else if count & (RWSEM_WRITER_LOCKED | RWSEM_FLAG_HANDOFF) == 0 {
            self.reader_owned_hint = 1;
            if rcnt == 1 && count & RWSEM_FLAG_WAITERS != 0 && self.first_waiter != 0 {
                self.mark_wake(WAKE_READ_OWNED);
            }
            return 1;
        }

        // queue
        let wi = curr - 1;
        let mut adjustment = -RWSEM_READER_BIAS;
        self.w[wi].wtype = WAITING_FOR_READ;
        self.w[wi].timeout = self.jiffies + RWSEM_WAIT_TIMEOUT;
        self.w[wi].handoff_set = 0;

        if self.first_waiter == 0 {
            if self.count & RWSEM_WRITER_MASK == 0 {
                self.reader_owned_hint = 1;
                return 1;
            }
            adjustment += RWSEM_FLAG_WAITERS;
            self.w[wi].next = wi;
            self.w[wi].prev = wi;
            self.first_waiter = curr;
        } else {
            let fi = self.first_waiter - 1;
            let fp = self.w[fi].prev;
            self.w[wi].next = fi;
            self.w[wi].prev = fp;
            self.w[fp].next = wi;
            self.w[fi].prev = wi;
        }
        self.w[wi].linked = true;
        self.count += adjustment;
        self.blocked[curr] = 1;
        self.cond_wake_waiter(self.count);
        if self.blocked[curr] != 0 {
            0
        } else {
            1
        }
    }

    pub fn down_write(&mut self, curr: usize) -> i32 {
        let count = self.count;
        if count & (RWSEM_LOCK_MASK | RWSEM_FLAG_HANDOFF) == 0 {
            self.count = count | RWSEM_WRITER_LOCKED;
            return 1;
        }
        let wi = curr - 1;
        self.w[wi].wtype = WAITING_FOR_WRITE;
        self.w[wi].timeout = self.jiffies + RWSEM_WAIT_TIMEOUT;
        self.w[wi].handoff_set = 0;

        if self.first_waiter != 0 {
            let fi = self.first_waiter - 1;
            let fp = self.w[fi].prev;
            self.w[wi].next = fi;
            self.w[wi].prev = fp;
            self.w[fp].next = wi;
            self.w[fi].prev = wi;
            self.w[wi].linked = true;
            self.blocked[curr] = 1;
            self.cond_wake_waiter(self.count);
        } else {
            self.w[wi].next = wi;
            self.w[wi].prev = wi;
            self.first_waiter = curr;
            self.w[wi].linked = true;
            self.count |= RWSEM_FLAG_WAITERS;
            self.blocked[curr] = 1;
        }
        if self.try_write_lock(wi) {
            self.blocked[curr] = 0;
            return 1;
        }
        0
    }

    pub fn wr_wake_iter(&mut self, curr: usize) -> i32 {
        let wi = curr - 1;
        if self.blocked[curr] == 0 {
            return -1;
        }
        if self.try_write_lock(wi) {
            self.blocked[curr] = 0;
            return 1;
        }
        0
    }

    pub fn up_read(&mut self) -> i32 {
        let tmp = self.count - RWSEM_READER_BIAS;
        self.count = tmp;
        if tmp & RWSEM_READER_MASK == 0 {
            self.reader_owned_hint = 0;
        }
        if tmp & (RWSEM_LOCK_MASK | RWSEM_FLAG_WAITERS) == RWSEM_FLAG_WAITERS {
            if self.first_waiter != 0 {
                self.mark_wake(WAKE_ANY);
            }
            return 1;
        }
        0
    }

    pub fn up_write(&mut self) -> i32 {
        let tmp = self.count;
        self.count = tmp - RWSEM_WRITER_LOCKED;
        if tmp & RWSEM_FLAG_WAITERS != 0 {
            if self.first_waiter != 0 {
                self.mark_wake(WAKE_ANY);
            }
            return 1;
        }
        0
    }

    pub fn downgrade_write(&mut self) -> i32 {
        self.count += RWSEM_READER_BIAS - RWSEM_WRITER_LOCKED;
        self.reader_owned_hint = 1;
        if self.first_waiter != 0 {
            self.mark_wake(WAKE_READ_OWNED);
        }
        0
    }

    pub fn del_waiter_pub(&mut self, wi: usize) -> bool {
        self.del_waiter(wi)
    }

    pub fn del_wake_waiter(&mut self, wi: usize) {
        if self.del_waiter(wi) {
            self.count &= !RWSEM_FLAG_WAITERS;
        }
    }
}
