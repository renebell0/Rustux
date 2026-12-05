//! Rust port of the buddy allocator core (mm/page_alloc.c extraction).
//! Index-addressed model; per-(order,migratetype) free lists as VecDeque
//! of pfns — push_front == list_add, push_back == list_add_tail,
//! front == first entry. Digest-relevant ordering is identical.

pub const MAX_PAGE_ORDER: usize = 10;
pub const NR_PAGE_ORDERS: usize = MAX_PAGE_ORDER + 1;
pub const PAGEBLOCK_ORDER: usize = 4;
pub const NPAGES: usize = 1024;
pub const MIGRATE_PCPTYPES: usize = 3;

use std::collections::VecDeque;

#[derive(Clone)]
pub struct Page {
    pub buddy: bool,
    pub private: u64,
    pub mt: usize,
}

pub struct FreeArea {
    pub free_list: [VecDeque<usize>; MIGRATE_PCPTYPES],
    pub nr_free: u64,
}

pub struct Zone {
    pub free_area: Vec<FreeArea>,
    pub nr_free_pages_blocks: i64,
    pub nr_free_pages: [i64; MIGRATE_PCPTYPES],
}

pub struct Pool {
    pub pages: Vec<Page>,
    pub zone: Zone,
}

impl Pool {
    pub fn new() -> Self {
        let mut free_area = Vec::new();
        for _ in 0..NR_PAGE_ORDERS {
            free_area.push(FreeArea {
                free_list: Default::default(),
                nr_free: 0,
            });
        }
        Pool {
            pages: vec![
                Page {
                    buddy: false,
                    private: 0,
                    mt: 1
                };
                NPAGES
            ],
            zone: Zone {
                free_area,
                nr_free_pages_blocks: 0,
                nr_free_pages: [0; MIGRATE_PCPTYPES],
            },
        }
    }

    fn account_freepages(&mut self, nr: i64, mt: usize) {
        self.zone.nr_free_pages[mt] += nr;
    }

    fn mod_zone_page_state_blocks(&mut self, nr: i64) {
        self.zone.nr_free_pages_blocks += nr;
    }

    fn set_buddy_order(&mut self, pfn: usize, order: u64) {
        self.pages[pfn].private = order;
        self.pages[pfn].buddy = true;
    }

    fn add_to_free_list(&mut self, pfn: usize, order: usize, mt: usize, tail: bool) {
        let nr_pages = 1i64 << order;
        let area = &mut self.zone.free_area[order];
        if tail {
            area.free_list[mt].push_back(pfn);
        } else {
            area.free_list[mt].push_front(pfn);
        }
        area.nr_free += 1;
        if order >= PAGEBLOCK_ORDER {
            self.mod_zone_page_state_blocks(nr_pages);
        }
    }

    fn del_page_from_free_list_inner(&mut self, pfn: usize, order: usize, _mt: usize) {
        let nr_pages = 1i64 << order;
        // C is pointer-based: list_del unlinks from whichever list the node
        // is actually on; the mt argument is unused in the extraction. Scan
        // all type lists at this order for behavioral fidelity.
        for mt in 0..MIGRATE_PCPTYPES {
            let area = &mut self.zone.free_area[order];
            if let Some(pos) = area.free_list[mt].iter().position(|&p| p == pfn) {
                area.free_list[mt].remove(pos);
                break;
            }
        }
        self.pages[pfn].buddy = false;
        self.pages[pfn].private = 0;
        self.zone.free_area[order].nr_free -= 1;
        if order >= PAGEBLOCK_ORDER {
            self.mod_zone_page_state_blocks(-nr_pages);
        }
    }

    fn get_page_from_free_area(&self, order: usize, mt: usize) -> Option<usize> {
        self.zone.free_area[order].free_list[mt].front().copied()
    }

    fn page_is_buddy(&self, buddy_pfn: i64, order: u64) -> bool {
        if buddy_pfn < 0 || buddy_pfn >= NPAGES as i64 {
            return false;
        }
        let b = &self.pages[buddy_pfn as usize];
        b.buddy && b.private == order
    }

    // upstream writes *buddy_pfn unconditionally (before validation) —
    // callers use the XOR value even when the buddy is invalid. Return
    // (xor_pfn, valid).
    fn find_buddy_page_pfn(&self, pfn: usize, order: u64) -> (usize, bool) {
        let buddy_pfn = pfn ^ (1usize << order);
        if buddy_pfn >= NPAGES {
            return (buddy_pfn, false);
        }
        (buddy_pfn, self.page_is_buddy(buddy_pfn as i64, order))
    }

    fn buddy_merge_likely(&self, pfn: usize, buddy_pfn: usize, order: u64) -> bool {
        if order as usize >= MAX_PAGE_ORDER - 1 {
            return false;
        }
        let higher_pfn = buddy_pfn & pfn;
        // find_buddy_page_pfn(higher_page, higher_pfn, order+1)
        let hb = higher_pfn ^ (1usize << (order + 1));
        if hb >= NPAGES {
            return false;
        }
        self.page_is_buddy(hb as i64, order + 1)
    }

    fn change_pageblock_range(&mut self, mut pfn: usize, start_order: usize, mt: usize) {
        let mut nr_pageblocks = 1usize << (start_order as i32 - PAGEBLOCK_ORDER as i32).max(0);
        // upstream: 1 << (start_order - pageblock_order); only called when order >= pageblock_order
        while nr_pageblocks > 0 {
            // C harness sets only each pageblock head's mt (upstream reads
            // mt only at block heads; digest samples non-head slots — replicate).
            self.pages[pfn].mt = mt;
            pfn += 1usize << PAGEBLOCK_ORDER;
            nr_pageblocks -= 1;
        }
    }

    pub fn free_one_page(&mut self, mut pfn: usize, mut order: usize, mt: usize) {
        let migratetype = mt;
        self.account_freepages(1i64 << order, migratetype);

        let mut buddy_pfn = 0usize;
        while order < MAX_PAGE_ORDER {
            let mut buddy_mt = migratetype;
            let (bpfn, valid) = self.find_buddy_page_pfn(pfn, order as u64);
            buddy_pfn = bpfn;
            if !valid {
                break;
            }
            let buddy = bpfn;

            if order >= PAGEBLOCK_ORDER {
                buddy_mt = self.pages[buddy].mt;
                if migratetype != buddy_mt
                    && !(migratetype < MIGRATE_PCPTYPES && buddy_mt < MIGRATE_PCPTYPES)
                {
                    break;
                }
            }

            self.del_page_from_free_list_inner(buddy, order, buddy_mt);

            if buddy_mt != migratetype {
                self.change_pageblock_range(buddy, order, migratetype);
            }

            let combined = buddy_pfn & pfn;
            pfn = combined;
            order += 1;
        }

        self.set_buddy_order(pfn, order as u64);
        let to_tail = self.buddy_merge_likely(pfn, buddy_pfn, order as u64);
        self.add_to_free_list(pfn, order, migratetype, to_tail);
    }

    fn expand(&mut self, pfn: usize, low: usize, mut high: usize, mt: usize) -> u64 {
        let mut size = 1usize << high;
        let mut nr_added = 0u64;
        while high > low {
            high -= 1;
            size >>= 1;
            self.add_to_free_list(pfn + size, high, mt, false);
            self.set_buddy_order(pfn + size, high as u64);
            nr_added += size as u64;
        }
        nr_added
    }

    fn page_del_and_expand(&mut self, pfn: usize, low: usize, high: usize, mt: usize) {
        let nr_pages = 1i64 << high;
        self.del_page_from_free_list_inner(pfn, high, mt);
        let nr_added = self.expand(pfn, low, high, mt);
        self.account_freepages(-(nr_pages - nr_added as i64), mt);
    }

    pub fn rmqueue_smallest(&mut self, order: usize, mt: usize) -> Option<usize> {
        let mut current_order = order;
        while current_order < NR_PAGE_ORDERS {
            if let Some(pfn) = self.get_page_from_free_area(current_order, mt) {
                self.page_del_and_expand(pfn, order, current_order, mt);
                return Some(pfn);
            }
            current_order += 1;
        }
        None
    }
}
