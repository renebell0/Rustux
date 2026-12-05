//! Rust port of the slub classic-core extraction.
//! Object identity: (slab_idx, obj_idx). Freepointers modeled per-object
//! instead of in-object memory — same chaining semantics.

pub const MAXSLABS: usize = 16;
pub const PAGE_SIZE: usize = 4096;

#[derive(Clone)]
pub struct Slab {
    pub freelist_head: i32, // obj index or -1
    pub fp: Vec<i32>,       // per-object next-free index or -1
    pub inuse: i32,
    pub objects: i32,
    pub on_partial: bool,
    pub active: bool,
}

impl Slab {
    pub fn new() -> Self {
        Slab {
            freelist_head: -1,
            fp: Vec::new(),
            inuse: 0,
            objects: 0,
            on_partial: false,
            active: false,
        }
    }
}

pub struct Cache {
    pub size: usize,
    pub min_partial: i32,
    pub c_page: i32,     // slab index or -1
    pub c_freelist: i32, // obj index within c_page or -1 (head); chain via fp of c_page
    pub partial: Vec<usize>,
    pub slabs: Vec<Slab>,
    pub slabs_used: usize,
}

impl Cache {
    pub fn new() -> Self {
        Cache {
            size: 64,
            min_partial: 2,
            c_page: -1,
            c_freelist: -1,
            partial: Vec::new(),
            slabs: (0..MAXSLABS).map(|_| Slab::new()).collect(),
            slabs_used: 0,
        }
    }

    pub fn reset(&mut self, objsize: usize, min_partial: i32) {
        *self = Cache::new();
        self.size = objsize;
        self.min_partial = min_partial;
    }

    fn build_slab_freelist(&mut self, si: usize, start: i32) {
        let slab = &mut self.slabs[si];
        if start >= slab.objects {
            slab.freelist_head = -1;
            return;
        }
        slab.freelist_head = start;
        let mut i = start;
        while i + 1 < slab.objects {
            slab.fp[i as usize] = i + 1;
            i += 1;
        }
        slab.fp[i as usize] = -1;
    }

    fn new_slab(&mut self) -> Option<usize> {
        if self.slabs_used >= MAXSLABS {
            return None;
        }
        let si = self.slabs_used;
        self.slabs_used += 1;
        let objects = (PAGE_SIZE / self.size) as i32;
        self.slabs[si].active = true;
        self.slabs[si].objects = objects;
        self.slabs[si].inuse = 0;
        self.slabs[si].on_partial = false;
        self.slabs[si].fp = vec![-1; objects as usize];
        self.build_slab_freelist(si, 0);
        Some(si)
    }

    fn discard_slab(&mut self, si: usize) {
        self.slabs[si].active = false;
        self.slabs[si].freelist_head = -1;
    }

    fn add_partial_tail(&mut self, si: usize) {
        if self.slabs[si].on_partial {
            return;
        }
        self.partial.push(si);
        self.slabs[si].on_partial = true;
    }

    fn remove_partial(&mut self, si: usize) {
        if let Some(pos) = self.partial.iter().position(|&x| x == si) {
            self.partial.remove(pos);
        }
        self.slabs[si].on_partial = false;
    }

    // __slab_free on a non-current slab: object obj in slab si
    pub fn slab_free_remote(&mut self, si: usize, obj: i32) {
        let was_full = self.slabs[si].freelist_head == -1;
        let old_head = self.slabs[si].freelist_head;
        self.slabs[si].fp[obj as usize] = old_head;
        self.slabs[si].freelist_head = obj;
        self.slabs[si].inuse -= 1;
        let new_inuse = self.slabs[si].inuse;

        if !was_full && new_inuse > 0 {
            return;
        }

        if new_inuse == 0 && self.partial.len() as i32 >= self.min_partial {
            if !was_full {
                self.remove_partial(si);
            }
            self.discard_slab(si);
            return;
        }

        if was_full {
            self.add_partial_tail(si);
        }
    }

    fn activate_slab(&mut self, si: usize) {
        self.c_page = si as i32;
        self.c_freelist = self.slabs[si].freelist_head;
        self.slabs[si].freelist_head = -1; // frozen while active
        if self.slabs[si].on_partial {
            self.remove_partial(si);
        }
    }

    fn alloc_from_current(&mut self) -> Option<(usize, i32)> {
        if self.c_page < 0 || self.c_freelist < 0 {
            return None;
        }
        let si = self.c_page as usize;
        let obj = self.c_freelist;
        self.c_freelist = self.slabs[si].fp[obj as usize];
        self.slabs[si].inuse += 1;
        Some((si, obj))
    }

    pub fn slab_alloc(&mut self) -> Option<(usize, i32)> {
        if let Some(r) = self.alloc_from_current() {
            return Some(r);
        }
        self.c_page = -1;

        if !self.partial.is_empty() {
            let si = self.partial[0];
            self.activate_slab(si);
            if let Some(r) = self.alloc_from_current() {
                return Some(r);
            }
        }

        match self.new_slab() {
            None => None,
            Some(si) => {
                self.activate_slab(si);
                self.alloc_from_current()
            }
        }
    }

    pub fn slab_free(&mut self, si: usize, obj: i32) {
        if self.c_page == si as i32 {
            // fastpath: push onto per-cpu freelist (chain lives in slab's fp array)
            let old = self.c_freelist;
            self.slabs[si].fp[obj as usize] = old;
            self.c_freelist = obj;
            self.slabs[si].inuse -= 1;
            return;
        }
        self.slab_free_remote(si, obj);
    }
}
