//! Port of listsort_core.c — distilled lib/list_sort.c bottom-up mergesort.

pub const LNIL: i32 = -1;
pub const LMAXN: usize = 64;
pub const LSENT: i32 = (LMAXN - 1) as i32;

#[derive(Clone, Copy)]
pub struct LsNode {
    pub next: i32,
    pub prev: i32,
    pub key: u32,
    pub inuse: i32,
}

pub struct LsList {
    pub n: [LsNode; LMAXN],
}

pub struct Rig {
    pub ln: LsList,
}

impl Rig {
    pub fn new() -> Self {
        let mut r = Rig {
            ln: LsList {
                n: [LsNode {
                    next: LNIL,
                    prev: LNIL,
                    key: 0,
                    inuse: 0,
                }; LMAXN],
            },
        };
        r.ls_reset();
        r
    }

    pub fn ls_reset(&mut self) {
        for node in self.ln.n.iter_mut() {
            node.next = LNIL;
            node.prev = LNIL;
            node.key = 0;
            node.inuse = 0;
        }
        let s = LSENT as usize;
        self.ln.n[s].next = LSENT;
        self.ln.n[s].prev = LSENT;
        self.ln.n[s].inuse = 1;
    }

    /// verbatim shape: merge — null-terminated singly-linked, prev unmaintained.
    /// tail_owner: -2 = write into `head` local; else node index.
    fn ls_merge<F: FnMut(u32, u32) -> i32>(&mut self, cmp: &mut F, mut a: i32, mut b: i32) -> i32 {
        let mut head = LNIL;
        let mut tail_owner: i32 = -2;

        loop {
            if cmp(self.ln.n[a as usize].key, self.ln.n[b as usize].key) <= 0 {
                if tail_owner == -2 {
                    head = a;
                } else {
                    self.ln.n[tail_owner as usize].next = a;
                }
                tail_owner = a;
                a = self.ln.n[a as usize].next;
                if a == LNIL {
                    if tail_owner == -2 {
                        head = b;
                    } else {
                        self.ln.n[tail_owner as usize].next = b;
                    }
                    break;
                }
            } else {
                if tail_owner == -2 {
                    head = b;
                } else {
                    self.ln.n[tail_owner as usize].next = b;
                }
                tail_owner = b;
                b = self.ln.n[b as usize].next;
                if b == LNIL {
                    if tail_owner == -2 {
                        head = a;
                    } else {
                        self.ln.n[tail_owner as usize].next = a;
                    }
                    break;
                }
            }
        }
        head
    }

    /// verbatim shape: merge_final — rebuilds prev links into sentinel head
    fn ls_merge_final<F: FnMut(u32, u32) -> i32>(&mut self, cmp: &mut F, mut a: i32, mut b: i32) {
        let mut tail = LSENT;
        loop {
            if cmp(self.ln.n[a as usize].key, self.ln.n[b as usize].key) <= 0 {
                self.ln.n[tail as usize].next = a;
                self.ln.n[a as usize].prev = tail;
                tail = a;
                a = self.ln.n[a as usize].next;
                if a == LNIL {
                    break;
                }
            } else {
                self.ln.n[tail as usize].next = b;
                self.ln.n[b as usize].prev = tail;
                tail = b;
                b = self.ln.n[b as usize].next;
                if b == LNIL {
                    b = a;
                    break;
                }
            }
        }
        self.ln.n[tail as usize].next = b;
        let mut bb = b;
        while bb != LNIL {
            self.ln.n[bb as usize].prev = tail;
            tail = bb;
            bb = self.ln.n[bb as usize].next;
        }
        self.ln.n[tail as usize].next = LSENT;
        self.ln.n[LSENT as usize].prev = tail;
    }

    /// verbatim shape: list_sort main
    pub fn list_sort_core<F: FnMut(u32, u32) -> i32>(&mut self, cmp: &mut F) {
        let mut list = self.ln.n[LSENT as usize].next;
        let mut pending = LNIL;
        let mut count: usize = 0;

        if list == self.ln.n[LSENT as usize].prev {
            return;
        }

        let last = self.ln.n[LSENT as usize].prev;
        self.ln.n[last as usize].next = LNIL;

        loop {
            // find least-significant clear bit in count, walking the prev chain
            let mut bits = count;
            let mut walk = pending;
            let mut owner: i32 = -2;
            while bits & 1 != 0 {
                owner = walk;
                walk = self.ln.n[walk as usize].prev;
                bits >>= 1;
            }

            if bits != 0 {
                let a2 = if owner == -2 {
                    pending
                } else {
                    self.ln.n[owner as usize].prev
                };
                let b2 = self.ln.n[a2 as usize].prev;
                let m = self.ls_merge(cmp, b2, a2);
                self.ln.n[m as usize].prev = self.ln.n[b2 as usize].prev;
                if owner == -2 {
                    pending = m;
                } else {
                    self.ln.n[owner as usize].prev = m;
                }
            }

            // move one element from input list to pending
            self.ln.n[list as usize].prev = pending;
            pending = list;
            list = self.ln.n[list as usize].next;
            self.ln.n[pending as usize].next = LNIL;
            count += 1;
            if list == LNIL {
                break;
            }
        }

        // end of input: merge all pending lists
        list = pending;
        pending = self.ln.n[pending as usize].prev;
        loop {
            let next = self.ln.n[pending as usize].prev;
            if next == LNIL {
                break;
            }
            list = self.ls_merge(cmp, pending, list);
            pending = next;
        }
        self.ls_merge_final(cmp, pending, list);
    }
}
