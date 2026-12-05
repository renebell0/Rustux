//! Rust port of the distilled semaphore/completion cores.
//! Mirrors lock_core.c semantics exactly.

pub const MAX_WAITERS: usize = 8;
pub const MAX_SEMS: usize = 4;
pub const MAX_CWAITERS: usize = 8;
pub const MAX_COMPS: usize = 4;
pub const MAX_TASKS: usize = 8;
const UINT_MAX_C: u32 = 0xffffffff;

#[derive(Clone, Copy)]
pub struct SemWaiter {
    pub next: i32,
    pub prev: i32,
    pub task: i32,
    pub up: i32,
}

pub struct Semaphore {
    pub count: u32,
    pub first_waiter: i32,
    pub waiters: [SemWaiter; MAX_WAITERS],
}

impl Semaphore {
    pub fn new(count: u32) -> Self {
        Semaphore {
            count,
            first_waiter: -1,
            waiters: [SemWaiter {
                next: -1,
                prev: -1,
                task: -1,
                up: 0,
            }; MAX_WAITERS],
        }
    }

    pub fn reinit(&mut self, count: u32) {
        self.count = count;
        self.first_waiter = -1;
        for w in self.waiters.iter_mut() {
            w.next = -1;
            w.prev = -1;
            w.task = -1;
            w.up = 0;
        }
    }

    fn add_waiter(&mut self, wi: usize) {
        let fi = self.first_waiter;
        if fi >= 0 {
            let fi = fi as usize;
            let tail = self.waiters[fi].prev as usize;
            self.waiters[wi].next = fi as i32;
            self.waiters[wi].prev = tail as i32;
            self.waiters[tail].next = wi as i32;
            self.waiters[fi].prev = wi as i32;
        } else {
            self.waiters[wi].next = wi as i32;
            self.waiters[wi].prev = wi as i32;
            self.first_waiter = wi as i32;
        }
        self.waiters[wi].up = 0;
    }

    fn del_waiter(&mut self, wi: usize) {
        let w = self.waiters[wi];
        if w.next == wi as i32 {
            self.first_waiter = -1;
            self.waiters[wi].next = -1;
            self.waiters[wi].prev = -1;
            return;
        }
        if self.first_waiter == wi as i32 {
            self.first_waiter = w.next;
        }
        let p = w.prev as usize;
        let n = w.next as usize;
        self.waiters[p].next = w.next;
        self.waiters[n].prev = w.prev;
        self.waiters[wi].next = -1;
        self.waiters[wi].prev = -1;
    }

    pub fn down(&mut self, wi: usize) -> i32 {
        if self.count > 0 {
            self.count -= 1;
            return 0;
        }
        self.add_waiter(wi);
        1
    }

    pub fn up(&mut self) -> i32 {
        if self.first_waiter < 0 {
            self.count += 1;
            return -1;
        }
        let fi = self.first_waiter as usize;
        self.del_waiter(fi);
        self.waiters[fi].up = 1;
        fi as i32
    }

    pub fn down_trylock(&mut self) -> i32 {
        let count = self.count as i32 - 1;
        if count >= 0 {
            self.count -= 1;
        }
        (count < 0) as i32
    }

    pub fn abort_wait(&mut self, wi: usize) {
        self.del_waiter(wi);
    }
}

pub struct Completion {
    pub done: u32,
    pub waiters: [i32; MAX_CWAITERS],
    pub nwaiters: usize,
}

impl Completion {
    pub fn new() -> Self {
        Completion {
            done: 0,
            waiters: [-1; MAX_CWAITERS],
            nwaiters: 0,
        }
    }

    pub fn complete_one(&mut self) -> i32 {
        if self.done != UINT_MAX_C {
            self.done += 1;
        }
        if self.nwaiters == 0 {
            return -1;
        }
        let t = self.waiters[0];
        for i in 0..self.nwaiters - 1 {
            self.waiters[i] = self.waiters[i + 1];
        }
        self.nwaiters -= 1;
        t
    }

    pub fn complete_all(&mut self, order: &mut [i32; MAX_CWAITERS]) -> i32 {
        let n = self.nwaiters;
        self.done = UINT_MAX_C;
        for i in 0..n {
            order[i] = self.waiters[i];
        }
        self.nwaiters = 0;
        n as i32
    }

    pub fn wait(&mut self, task: i32) -> i32 {
        if self.done != 0 {
            if self.done != UINT_MAX_C {
                self.done -= 1;
            }
            return 1;
        }
        if self.nwaiters < MAX_CWAITERS {
            self.waiters[self.nwaiters] = task;
            self.nwaiters += 1;
        }
        0
    }

    pub fn consume(&mut self) {
        if self.done != UINT_MAX_C {
            self.done -= 1;
        }
    }
}

// ---- harness mirror ----

pub struct World {
    pub sems: Vec<Semaphore>,
    pub comps: Vec<Completion>,
    pub task_state: [i32; MAX_TASKS],
    pub task_sem: [i32; MAX_TASKS],
    pub task_comp: [i32; MAX_TASKS],
    pub wake_order: [i32; MAX_CWAITERS],
}

impl World {
    pub fn new() -> Self {
        let mut sems = Vec::new();
        for _ in 0..MAX_SEMS {
            sems.push(Semaphore::new(1));
        }
        let mut comps = Vec::new();
        for _ in 0..MAX_COMPS {
            comps.push(Completion::new());
        }
        World {
            sems,
            comps,
            task_state: [0; MAX_TASKS],
            task_sem: [-1; MAX_TASKS],
            task_comp: [-1; MAX_TASKS],
            wake_order: [0; MAX_CWAITERS],
        }
    }

    pub fn op_down(&mut self, t: usize, si: i32) -> i32 {
        let si2 = (si as usize) & (MAX_SEMS - 1);
        if self.task_state[t] != 0 {
            return -9;
        }
        let r = self.sems[si2].down(t);
        if r != 0 {
            self.task_state[t] = 1;
            self.task_sem[t] = si2 as i32;
            self.sems[si2].waiters[t].task = t as i32;
        }
        r
    }

    pub fn op_trydown(&mut self, t: usize, si: i32) -> i32 {
        if self.task_state[t] != 0 {
            return -9;
        }
        let si2 = (si as usize) & (MAX_SEMS - 1);
        self.sems[si2].down_trylock()
    }

    pub fn op_up(&mut self, si: i32) -> i32 {
        let si2 = (si as usize) & (MAX_SEMS - 1);
        let w = self.sems[si2].up();
        if w >= 0 {
            let wu = w as usize;
            self.task_state[wu] = 0;
            self.task_sem[wu] = -1;
        }
        w + 1
    }

    pub fn op_abort(&mut self, t: usize) -> i32 {
        if self.task_state[t] != 1 {
            return -9;
        }
        let si = self.task_sem[t] as usize;
        self.sems[si].abort_wait(t);
        self.task_state[t] = 0;
        self.task_sem[t] = -1;
        0
    }

    pub fn op_waitcomp(&mut self, t: usize, ci: i32) -> i32 {
        if self.task_state[t] != 0 {
            return -9;
        }
        let ci2 = (ci as usize) & (MAX_COMPS - 1);
        let r = self.comps[ci2].wait(t as i32);
        if r == 0 {
            self.task_state[t] = 2;
            self.task_comp[t] = ci2 as i32;
        }
        r
    }

    pub fn op_complete(&mut self, ci: i32) -> i32 {
        let ci2 = (ci as usize) & (MAX_COMPS - 1);
        let t = self.comps[ci2].complete_one();
        if t >= 0 {
            self.comps[ci2].consume();
            self.task_state[t as usize] = 0;
            self.task_comp[t as usize] = -1;
        }
        t + 1
    }

    pub fn op_complete_all(&mut self, ci: i32) -> i32 {
        let ci2 = (ci as usize) & (MAX_COMPS - 1);
        let mut order = self.wake_order;
        let n = self.comps[ci2].complete_all(&mut order);
        self.wake_order = order;
        for i in 0..n as usize {
            let t = self.wake_order[i] as usize;
            self.task_state[t] = 0;
            self.task_comp[t] = -1;
        }
        n
    }

    pub fn op_seminit(&mut self, si: i32, count: u32) -> i32 {
        let si2 = (si as usize) & (MAX_SEMS - 1);
        if self.sems[si2].first_waiter >= 0 {
            return -9;
        }
        self.sems[si2].reinit(count);
        0
    }
}

fn fnv1a_u64(mut h: u64, v: u64) -> u64 {
    for i in 0..8 {
        h ^= (v >> (i * 8)) & 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn snapshot(w: &World) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for i in 0..MAX_SEMS {
        h = fnv1a_u64(h, w.sems[i].count as u64);
        h = fnv1a_u64(h, (w.sems[i].first_waiter + 2) as u64);
        for j in 0..MAX_WAITERS {
            h = fnv1a_u64(h, (w.sems[i].waiters[j].next + 2) as u64);
            h = fnv1a_u64(h, (w.sems[i].waiters[j].prev + 2) as u64);
            h = fnv1a_u64(h, (w.sems[i].waiters[j].up + 1) as u64);
        }
    }
    for i in 0..MAX_COMPS {
        h = fnv1a_u64(h, w.comps[i].done as u64);
        h = fnv1a_u64(h, w.comps[i].nwaiters as u64);
        for j in 0..MAX_CWAITERS {
            h = fnv1a_u64(h, (w.comps[i].waiters[j] + 2) as u64);
        }
    }
    for i in 0..MAX_TASKS {
        let v = (w.task_state[i] + (w.task_sem[i] + 2) * 4 + (w.task_comp[i] + 2) * 32) as u64;
        h = fnv1a_u64(h, v);
    }
    h
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
}

pub fn run_scenario(seed: u64, ops: usize) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut w = World::new();
    let mut lcg = Lcg(seed);
    for _ in 0..ops {
        let r = lcg.next();
        let op = (r % 12) as usize;
        let t = ((r / 12) % MAX_TASKS as u64) as usize;
        let obj = ((r / 96) % 4) as i32;
        let rc = match op {
            0..=2 => w.op_down(t, obj),
            3 => w.op_trydown(t, obj),
            4 | 5 => w.op_up(obj),
            6 => w.op_abort(t),
            7 | 8 => w.op_waitcomp(t, obj),
            9 => w.op_complete(obj),
            10 => w.op_complete_all(obj),
            _ => w.op_seminit(obj, ((r / 384) % 4) as u32),
        };
        h ^= snapshot(&w);
        h = h.wrapping_mul(0x100000001b3);
        h = fnv1a_u64(h, (rc + 16) as u64);
    }
    h
}
