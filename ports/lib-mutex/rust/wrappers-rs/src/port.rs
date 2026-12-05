//! Rust port of mutex_core.c — owner-word protocol, handoff/pickup,
//! first_waiter circular list. Mirrors the C exactly.

pub const MUTEX_FLAG_WAITERS: u64 = 0x01;
pub const MUTEX_FLAG_HANDOFF: u64 = 0x02;
pub const MUTEX_FLAG_PICKUP: u64 = 0x04;
pub const MUTEX_FLAGS: u64 = 0x07;
pub const MTASKS: usize = 6;

pub struct Mlock {
    pub owner: u64,
    // circular list of waiter task ids; first_waiter anchoring modeled
    // as an explicit ring: waiters[0] is the anchor position
    pub first_waiter: usize, // index+1 into slots, 0 = none
    pub slots: [WaiterSlot; MTASKS],
    pub blocked: [i32; MTASKS + 1],
}

#[derive(Clone, Copy)]
pub struct WaiterSlot {
    pub next: usize, // slot indices, 0-based; points to self when unlinked
    pub prev: usize,
    pub linked: bool,
}

impl Default for Mlock {
    fn default() -> Self {
        Self::new()
    }
}

impl Mlock {
    pub fn new() -> Self {
        let mut slots = [WaiterSlot {
            next: 0,
            prev: 0,
            linked: false,
        }; MTASKS];
        for (i, s) in slots.iter_mut().enumerate() {
            s.next = i;
            s.prev = i;
        }
        Mlock {
            owner: 0,
            first_waiter: 0,
            slots,
            blocked: [0; MTASKS + 1],
        }
    }

    fn trylock_common(&mut self, curr: usize, handoff: bool) -> bool {
        let owner = self.owner;
        let mut flags = owner & MUTEX_FLAGS;
        let mut task = owner & !MUTEX_FLAGS;
        let curtok = (curr as u64) << 3;

        if task != 0 {
            if flags & MUTEX_FLAG_PICKUP != 0 {
                if task != curtok {
                    return false;
                }
                flags &= !MUTEX_FLAG_PICKUP;
            } else if handoff {
                if flags & MUTEX_FLAG_HANDOFF != 0 {
                    return false;
                }
                flags |= MUTEX_FLAG_HANDOFF;
                self.owner = task | flags;
                return false;
            } else {
                return false;
            }
        } else {
            task = curtok;
        }

        self.owner = task | flags;
        true
    }

    pub fn trylock(&mut self, curr: usize) -> bool {
        self.trylock_common(curr, false)
    }

    pub fn trylock_or_handoff(&mut self, curr: usize, handoff: bool) -> bool {
        self.trylock_common(curr, handoff)
    }

    fn add_waiter(&mut self, wi: usize) {
        if self.first_waiter != 0 {
            let fi = self.first_waiter - 1;
            // splice before first: waiter->next = first, prev = first->prev
            let fp = self.slots[fi].prev;
            self.slots[wi].next = fi;
            self.slots[wi].prev = fp;
            self.slots[fp].next = wi;
            self.slots[fi].prev = wi;
        } else {
            self.slots[wi].next = wi;
            self.slots[wi].prev = wi;
            self.first_waiter = wi + 1;
            self.owner |= MUTEX_FLAG_WAITERS;
        }
        self.slots[wi].linked = true;
    }

    fn remove_waiter(&mut self, wi: usize) {
        if self.slots[wi].next == wi {
            // sole entry
            self.owner &= !MUTEX_FLAGS;
            self.first_waiter = 0;
        } else {
            if self.first_waiter == wi + 1 {
                self.first_waiter = self.slots[wi].next + 1;
            }
            let n = self.slots[wi].next;
            let p = self.slots[wi].prev;
            self.slots[p].next = n;
            self.slots[n].prev = p;
            self.slots[wi].next = wi;
            self.slots[wi].prev = wi;
        }
        self.slots[wi].linked = false;
    }

    fn handoff(&mut self, task: usize) {
        let owner = self.owner;
        let mut n = owner & MUTEX_FLAG_WAITERS;
        n |= (task as u64) << 3;
        if task != 0 {
            n |= MUTEX_FLAG_PICKUP;
        }
        self.owner = n;
    }

    pub fn lock_op(&mut self, curr: usize) -> i32 {
        if self.owner == 0 {
            self.owner = (curr as u64) << 3;
            return 1;
        }
        if self.trylock(curr) {
            return 1;
        }
        let wi = curr - 1;
        if !self.slots[wi].linked {
            self.add_waiter(wi);
            self.blocked[curr] = 1;
        }
        0
    }

    pub fn wake_iter_op(&mut self, curr: usize) -> i32 {
        let wi = curr - 1;
        if self.blocked[curr] == 0 {
            return -1;
        }
        if self.trylock(curr) {
            self.remove_waiter(wi);
            self.blocked[curr] = 0;
            return 1;
        }
        let first = self.first_waiter == wi + 1;
        if self.trylock_or_handoff(curr, first) {
            self.remove_waiter(wi);
            self.blocked[curr] = 0;
            return 1;
        }
        0
    }

    pub fn unlock_op(&mut self, curr: usize) -> i32 {
        let owner = self.owner;
        if (owner & !MUTEX_FLAGS) != (curr as u64) << 3 {
            return -1;
        }
        if owner & MUTEX_FLAG_HANDOFF == 0 {
            self.owner = owner & MUTEX_FLAGS;
            if owner & MUTEX_FLAG_WAITERS == 0 {
                return 0;
            }
        }
        let mut wake = 0usize;
        if self.first_waiter != 0 {
            wake = self.first_waiter; // task id == slot index + 1
        }
        if self.owner & MUTEX_FLAG_HANDOFF != 0 {
            self.handoff(wake);
        }
        wake as i32
    }

    pub fn abort_op(&mut self, curr: usize) -> i32 {
        let wi = curr - 1;
        if self.blocked[curr] == 0 {
            return -1;
        }
        self.remove_waiter(wi);
        self.blocked[curr] = 0;
        0
    }
}
