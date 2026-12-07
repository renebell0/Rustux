pub mod port;

use port::*;
use std::cell::Cell;

/* Mirror of wrappers.c wrap_genalloc. Fake virt bases come from a
 * per-call counter; digests mix addr->chunk-offset, never raw addrs. */

struct Rac {
    state: Cell<u64>,
}

impl Rac {
    fn xr(&self) -> u64 {
        let mut x = self.state.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state.set(x);
        x
    }
}

struct Mac {
    acc: Cell<u64>,
}

impl Mac {
    fn mix(&self, v: u64) {
        let mut acc = self.acc.get();
        acc ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(acc << 6)
            .wrapping_add(acc >> 2);
        acc = acc.rotate_left(7);
        acc ^= v.wrapping_mul(0xbf58476d1ce4e5b9);
        self.acc.set(acc);
    }
}

const MAXPOOLS: usize = 4;
const MAXALLOCS: usize = 512;

#[derive(Clone, Copy)]
struct AllocRec {
    pool: usize,
    addr: u64,
    size: usize,
    used: bool,
}

const PHYS_BASE: u64 = 0x400000;
const OWNER_BASE: u64 = 0x7fff0000;
const VIRT_START: u64 = 0x100000;

struct Harness {
    rac: Rac,
    mac: Mac,
    pools: Vec<Option<GenPool>>,
    allocs: Vec<AllocRec>,
    nallocs: usize,
    align_data: [i32; 8],
    fixed_data: [u64; 8],
    next_virt: u64,
}

impl Harness {
    fn new(sel: i32, spare: i32) -> Self {
        // C computes (sel + 1) and (spare + 1) in `int` (wrapping),
        // then casts to uint64_t (sign-extend) before use.
        let seed = 0x9e3779b97f4a7c15u64
            ^ ((sel.wrapping_add(1) as u64).wrapping_mul(0xbf58476d1ce4e5b9))
            ^ ((spare.wrapping_add(1) as u64) << 32);
        let mut align_data = [0i32; 8];
        let mut fixed_data = [0u64; 8];
        for i in 0..8usize {
            align_data[i] = 1 << (i % 6);
            fixed_data[i] = (i as u64 * 977) * 16;
        }
        Harness {
            rac: Rac {
                state: Cell::new(seed),
            },
            mac: Mac {
                acc: Cell::new(0x123456789abcdef0u64 ^ sel as u64),
            },
            pools: (0..MAXPOOLS).map(|_| None).collect(),
            allocs: vec![
                AllocRec {
                    pool: 0,
                    addr: 0,
                    size: 0,
                    used: false
                };
                MAXALLOCS
            ],
            nallocs: 0,
            align_data,
            fixed_data,
            next_virt: VIRT_START,
        }
    }

    fn mix(&self, v: u64) {
        self.mac.mix(v);
    }

    fn xr(&self) -> u64 {
        self.rac.xr()
    }

    /// offset of addr inside its chunk, or u64::MAX (C: ~0)
    fn addr_off(&self, pi: usize, addr: u64) -> u64 {
        if let Some(Some(p)) = self.pools.get(pi) {
            for c in &p.chunks {
                if addr >= c.start_addr && addr <= c.end_addr {
                    return addr - c.start_addr;
                }
            }
        }
        u64::MAX
    }

    /// charged size = nbits << order, matching alloc_algo_owner accounting
    fn charged(&self, pi: usize, size: usize) -> usize {
        if size == 0 {
            return 0;
        }
        let order = self.pools[pi].as_ref().unwrap().min_alloc_order;
        let nbits = (((size as u64) + (1u64 << order) - 1) >> order) as usize;
        nbits.wrapping_shl(order as u32)
    }

    fn track_alloc(&mut self, pi: usize, addr: u64, size: usize) {
        if addr == 0 {
            return;
        }
        for a in self.allocs.iter_mut() {
            if !a.used {
                *a = AllocRec {
                    pool: pi,
                    addr,
                    size,
                    used: true,
                };
                self.nallocs += 1;
                return;
            }
        }
    }

    fn free_all(&mut self, pi: usize) {
        for i in 0..MAXALLOCS {
            if self.allocs[i].used && self.allocs[i].pool == pi {
                let (addr, size) = (self.allocs[i].addr, self.allocs[i].size);
                if let Some(p) = self.pools[pi].as_mut() {
                    gen_pool_free(p, addr, size);
                }
                self.allocs[i].used = false;
                self.nallocs -= 1;
            }
        }
    }

    fn pick_size(&self) -> usize {
        let r = self.xr();
        (match r % 8 {
            0 => 0,
            1 => (r >> 8) % 64,
            2 => (r >> 8) % 256,
            3 => (r >> 8) % 1024,
            4 => (r >> 8) % 4096,
            5 => (r >> 8) % 65536,
            6 => ((r >> 8) % 16) << 16,
            _ => ((r >> 8) % 4) << 20,
        }) as usize
    }

    fn add_chunk(&mut self, pi: usize, ci_tag: u64) {
        let order = self.pools[pi].as_ref().unwrap().min_alloc_order as u32;
        let pbase = PHYS_BASE + (pi as u64 * 4 + ci_tag) * 0x40000 + (self.xr() % 0x1000);
        let mut csz = 4096 + (self.xr() % (1 << 18)) as usize;
        csz = (csz + ((1usize << order) - 1)) & !((1usize << order) - 1);
        let virt = self.next_virt;
        self.next_virt += (csz as u64 + 63) & !63;
        let owner = OWNER_BASE + pi as u64 * 16 + ci_tag;
        if let Some(p) = self.pools[pi].as_mut() {
            let rc = gen_pool_add_owner(p, virt, pbase, csz, -1, owner);
            self.mix(rc as u64);
            self.mix(pbase);
            self.mix(csz as u64);
        }
    }

    fn do_alloc(&mut self, pi: usize, algo: AlgoFn, data: AlgoData, with_owner: bool) {
        let size = self.pick_size();
        let mut owner: u64 = 0;
        let addr = {
            let p = match self.pools[pi].as_mut() {
                Some(p) => p,
                None => return,
            };
            if with_owner {
                gen_pool_alloc_algo_owner(p, size, algo, data, Some(&mut owner))
            } else {
                gen_pool_alloc_algo(p, size, algo, data)
            }
        };
        let off = if addr != 0 {
            self.addr_off(pi, addr)
        } else {
            u64::MAX
        };
        self.mix(off);
        self.mix(size as u64);
        if with_owner {
            self.mix(owner);
        }
        let ch = self.charged(pi, size);
        self.track_alloc(pi, addr, ch);
    }

    /// cases 14/15 share the C chunk-pick loop: iterate the pool's chunks
    /// in INSERTION order (C's chunks[] table) = reverse list order.
    fn pick_chunk_addr(&self, pi: usize) -> u64 {
        let p = self.pools[pi].as_ref().unwrap();
        for c in p.chunks.iter().rev() {
            if self.xr() & 1 == 1 {
                let span = c.end_addr - c.start_addr + 1;
                return c.start_addr + self.xr() % span;
            }
        }
        PHYS_BASE + (self.xr() % 0x80000)
    }

    fn run(&mut self) -> u64 {
        let npools = 1 + (self.xr() % MAXPOOLS as u64) as usize;
        self.mix(npools as u64);
        for pi in 0..npools {
            let order = (self.xr() % 7) as i32;
            self.pools[pi] = Some(gen_pool_create(order, -1));
            self.mix(1);
            self.mix(order as u64);
            let nchunks = 1 + (self.xr() % 3) as usize;
            for ci in 0..nchunks {
                self.add_chunk(pi, ci as u64);
            }
        }

        let nops = 24 + (self.xr() % 40) as usize;
        for _op in 0..nops {
            let pi = (self.xr() % npools as u64) as usize;
            if self.pools[pi].is_none() {
                continue;
            }
            let r = self.xr();
            match r % 20 {
                0..=2 => {
                    let (a, d) = {
                        let p = self.pools[pi].as_ref().unwrap();
                        (p.algo, p.data)
                    };
                    self.do_alloc(pi, a, d, false);
                }
                3 => self.do_alloc(pi, AlgoFn::FirstFit, AlgoData::None, false),
                4 => {
                    let ai = (self.xr() % 8) as usize;
                    self.do_alloc(
                        pi,
                        AlgoFn::FirstFitAlign,
                        AlgoData::Align(self.align_data[ai]),
                        false,
                    );
                }
                5 => {
                    let fi = (self.xr() % 8) as usize;
                    self.do_alloc(
                        pi,
                        AlgoFn::FixedAlloc,
                        AlgoData::Fixed(self.fixed_data[fi]),
                        false,
                    );
                }
                6 => self.do_alloc(pi, AlgoFn::FirstFitOrderAlign, AlgoData::None, false),
                7 => self.do_alloc(pi, AlgoFn::BestFit, AlgoData::None, false),
                8 => {
                    let (a, d) = {
                        let p = self.pools[pi].as_ref().unwrap();
                        (p.algo, p.data)
                    };
                    self.do_alloc(pi, a, d, true);
                }
                9 => {
                    let size = self.pick_size();
                    let mut dma = 0u64;
                    let v = {
                        let p = self.pools[pi].as_mut().unwrap();
                        gen_pool_dma_alloc(p, size, &mut dma)
                    };
                    self.mix(if v != 0 {
                        self.addr_off(pi, v)
                    } else {
                        u64::MAX
                    });
                    self.mix(dma);
                    let ch = self.charged(pi, size);
                    self.track_alloc(pi, v, ch);
                }
                10 => {
                    let size = self.pick_size();
                    let mut dma = 0u64;
                    let ai = (self.xr() % 8) as usize;
                    let v = {
                        let p = self.pools[pi].as_mut().unwrap();
                        gen_pool_dma_alloc_align(p, size, &mut dma, self.align_data[ai])
                    };
                    self.mix(if v != 0 {
                        self.addr_off(pi, v)
                    } else {
                        u64::MAX
                    });
                    self.mix(dma);
                    let ch = self.charged(pi, size);
                    self.track_alloc(pi, v, ch);
                }
                11 => {
                    let size = self.pick_size();
                    let mut dma = 0u64;
                    let v = {
                        let p = self.pools[pi].as_mut().unwrap();
                        gen_pool_dma_zalloc(p, size, &mut dma)
                    };
                    self.mix(if v != 0 {
                        self.addr_off(pi, v)
                    } else {
                        u64::MAX
                    });
                    self.mix(dma);
                    let ch = self.charged(pi, size);
                    self.track_alloc(pi, v, ch);
                }
                12 | 13 => {
                    if self.nallocs == 0 {
                        continue;
                    }
                    let idx = (self.xr() % self.nallocs as u64) as usize;
                    let mut seen = -1i64;
                    for i in 0..MAXALLOCS {
                        if !self.allocs[i].used {
                            continue;
                        }
                        seen += 1;
                        if seen as usize == idx {
                            let (ap, addr, sz) = (
                                self.allocs[i].pool,
                                self.allocs[i].addr,
                                self.allocs[i].size,
                            );
                            let mut owner = 0u64;
                            if let Some(p) = self.pools[ap].as_mut() {
                                gen_pool_free_owner(p, addr, sz, Some(&mut owner));
                            }
                            self.mix(owner);
                            self.allocs[i].used = false;
                            self.nallocs -= 1;
                            break;
                        }
                    }
                }
                14 | 15 => {
                    let a = self.pick_chunk_addr(pi);
                    if r % 20 == 14 {
                        let pa = {
                            let p = self.pools[pi].as_ref().unwrap();
                            p.chunks
                                .iter()
                                .find(|c| a >= c.start_addr && a <= c.end_addr)
                                .map(|c| c.phys_addr + (a - c.start_addr))
                                .unwrap_or(u64::MAX)
                        };
                        self.mix(pa);
                    } else {
                        let sz = 1 + (self.xr() % 4096) as usize;
                        let found = {
                            let p = self.pools[pi].as_ref().unwrap();
                            let end = a + sz as u64 - 1;
                            p.chunks
                                .iter()
                                .any(|c| a >= c.start_addr && a <= c.end_addr && end <= c.end_addr)
                        };
                        self.mix(found as u64);
                    }
                }
                16 => {
                    let p = self.pools[pi].as_ref().unwrap();
                    self.mix(gen_pool_avail(p) as u64);
                    self.mix(gen_pool_size(p) as u64);
                }
                17 => {
                    let ai = (self.xr() % 8) as usize;
                    let which = (self.xr() % 5) as usize;
                    let (algo, data, dcode) = match which {
                        0 => (AlgoFn::FirstFit, AlgoData::None, 0u64),
                        1 => (
                            AlgoFn::FirstFitAlign,
                            AlgoData::Align(self.align_data[ai]),
                            100 + ai as u64,
                        ),
                        2 => (
                            AlgoFn::FixedAlloc,
                            AlgoData::Fixed(self.fixed_data[ai]),
                            200 + ai as u64,
                        ),
                        3 => (AlgoFn::FirstFitOrderAlign, AlgoData::None, 0),
                        _ => (AlgoFn::BestFit, AlgoData::None, 0),
                    };
                    let p = self.pools[pi].as_mut().unwrap();
                    gen_pool_set_algo(p, Some(algo), data);
                    self.mix(which as u64 + 1);
                    self.mix(dcode);
                }
                18 => {
                    let mut count = 0u64;
                    let mut avail_sum = 0u64;
                    {
                        let p = self.pools[pi].as_ref().unwrap();
                        gen_pool_for_each_chunk(p, |c| {
                            count += 1;
                            avail_sum += c.avail as u64;
                            self.mix(c.phys_addr);
                            self.mix(chunk_size(c));
                            self.mix(c.owner);
                        });
                    }
                    self.mix(count);
                    self.mix(avail_sum);
                }
                _ => {
                    self.add_chunk(pi, 8);
                }
            }
        }

        for pi in 0..npools {
            if self.pools[pi].is_none() {
                continue;
            }
            self.free_all(pi);
            if let Some(p) = self.pools[pi].take() {
                gen_pool_destroy(p);
            }
        }
        self.mix(self.nallocs as u64);
        self.mac.acc.get()
    }
}

#[no_mangle]
pub extern "C" fn wrap_genalloc(sel: i32, spare: i32) -> u64 {
    let mut h = Harness::new(sel, spare);
    h.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mkpool(order: i32, chunks: &[(u64, u64, usize, u64)]) -> GenPool {
        let mut p = gen_pool_create(order, -1);
        for &(virt, phys, size, owner) in chunks {
            assert_eq!(gen_pool_add_owner(&mut p, virt, phys, size, -1, owner), 0);
        }
        p
    }

    #[test]
    fn first_fit_alloc_free() {
        let mut p = mkpool(0, &[(0x100000, 0x500000, 1024, 0)]);
        let a1 = gen_pool_alloc(&mut p, 100);
        assert_eq!(a1, 0x100000);
        assert_eq!(gen_pool_avail(&p), 1024 - 100);
        let a2 = gen_pool_alloc(&mut p, 100);
        assert_eq!(a2, 0x100000 + 100);
        gen_pool_free(&mut p, a1, 100);
        assert_eq!(gen_pool_avail(&p), 1024 - 100);
        let a3 = gen_pool_alloc(&mut p, 100);
        assert_eq!(a3, 0x100000);
        gen_pool_free(&mut p, a2, 100);
        gen_pool_free(&mut p, a3, 100);
        assert_eq!(gen_pool_avail(&p), 1024);
        gen_pool_destroy(p);
    }

    #[test]
    fn order_unit_charging() {
        let mut p = mkpool(4, &[(0x100000, 0, 256, 0)]);
        let a = gen_pool_alloc(&mut p, 20);
        assert_eq!(a, 0x100000);
        assert_eq!(gen_pool_avail(&p), 256 - 32);
        gen_pool_free(&mut p, a, 20);
        assert_eq!(gen_pool_avail(&p), 256);
        gen_pool_destroy(p);
    }

    #[test]
    fn edge_and_queries() {
        let mut p = mkpool(0, &[(0x100000, 0xdead0000, 512, 0x5150)]);
        assert_eq!(gen_pool_alloc(&mut p, 0), 0);
        assert_eq!(gen_pool_alloc(&mut p, 4096), 0);
        let a = gen_pool_alloc(&mut p, 64);
        assert_eq!(a, 0x100000);
        assert_eq!(gen_pool_virt_to_phys(&p, a), 0xdead0000);
        assert_eq!(gen_pool_virt_to_phys(&p, a + 63), 0xdead0000 + 63);
        assert_eq!(gen_pool_virt_to_phys(&p, 0x100000 + 512), u64::MAX);
        assert!(gen_pool_has_addr(&p, a, 64));
        assert!(!gen_pool_has_addr(&p, a, 513));
        assert!(gen_pool_has_addr(&p, a + 400, 100));
        assert!(!gen_pool_has_addr(&p, a + 400, 200));
        let mut owner = 0u64;
        gen_pool_free_owner(&mut p, a, 64, Some(&mut owner));
        assert_eq!(owner, 0x5150);
        gen_pool_destroy(p);
    }

    #[test]
    fn best_fit_vs_first_fit() {
        let mut p = mkpool(0, &[(0x100000, 0, 1024, 0)]);
        let a1 = gen_pool_alloc(&mut p, 100);
        let a2 = gen_pool_alloc(&mut p, 500);
        let a3 = gen_pool_alloc(&mut p, 324);
        gen_pool_free(&mut p, a2, 500);
        let b1 = gen_pool_alloc_algo(&mut p, 50, AlgoFn::BestFit, AlgoData::None);
        assert_eq!(b1, 0x100000 + 924);
        let b2 = gen_pool_alloc_algo(&mut p, 50, AlgoFn::FirstFit, AlgoData::None);
        assert_eq!(b2, 0x100000 + 100);
        gen_pool_free(&mut p, a1, 100);
        gen_pool_free(&mut p, b2, 50);
        gen_pool_free(&mut p, a3, 324);
        gen_pool_free(&mut p, b1, 50);
        gen_pool_destroy(p);
    }

    #[test]
    fn align_and_fixed_and_zalloc() {
        let mut p = mkpool(0, &[(0x100000, 0, 1024, 0)]);
        // 64-aligned virt base so align_off == 0 like the C harness
        let pre = gen_pool_alloc(&mut p, 8);
        assert_eq!(pre, 0x100000);
        let a = gen_pool_alloc_algo(&mut p, 16, AlgoFn::FirstFitAlign, AlgoData::Align(64));
        assert_ne!(a, 0);
        assert_eq!((a - 0x100000) % 64, 0);
        // fixed_alloc at offset 256
        let mut p2 = mkpool(0, &[(0x200000, 0, 1024, 0)]);
        let f = gen_pool_alloc_algo(&mut p2, 32, AlgoFn::FixedAlloc, AlgoData::Fixed(256));
        assert_eq!(f, 0x200000 + 256);
        let f2 = gen_pool_alloc_algo(&mut p2, 32, AlgoFn::FixedAlloc, AlgoData::Fixed(256));
        assert_eq!(f2, 0);
        // dma_zalloc zeroes backing store
        let mut dma = 0u64;
        let z = gen_pool_dma_zalloc(&mut p2, 16, &mut dma);
        assert_ne!(z, 0);
        let ci = p2
            .chunks
            .iter()
            .position(|c| z >= c.start_addr && z <= c.end_addr)
            .unwrap();
        let off = (z - p2.chunks[ci].start_addr) as usize;
        assert!(p2.chunks[ci].mem[off..off + 16].iter().all(|&b| b == 0));
        // misaligned fixed offset on order-4 pool -> WARN + fail
        let mut p3 = mkpool(4, &[(0x300000, 0, 256, 0)]);
        let f3 = gen_pool_alloc_algo(&mut p3, 16, AlgoFn::FixedAlloc, AlgoData::Fixed(8));
        assert_eq!(f3, 0);
        gen_pool_free(&mut p, pre, 8);
        gen_pool_free(&mut p, a, 16);
        gen_pool_free(&mut p2, f, 32);
        gen_pool_free(&mut p2, z, 16);
        gen_pool_destroy(p);
        gen_pool_destroy(p2);
        gen_pool_destroy(p3);
    }

    #[test]
    fn multi_chunk_and_set_algo() {
        let mut p = mkpool(0, &[(0x100000, 0x1000, 128, 1), (0x200000, 0x2000, 128, 2)]);
        // second add prepends -> head is the 0x200000 chunk
        let a = gen_pool_alloc(&mut p, 64);
        assert_eq!(a, 0x200000);
        assert_eq!(gen_pool_virt_to_phys(&p, a), 0x2000);
        let b = gen_pool_alloc(&mut p, 64);
        assert_eq!(b, 0x200000 + 64);
        let c = gen_pool_alloc(&mut p, 64);
        assert_eq!(c, 0x100000);
        assert_eq!(gen_pool_virt_to_phys(&p, c), 0x1000);
        assert!(!gen_pool_has_addr(&p, 0x200000 + 64, 128));
        assert!(gen_pool_has_addr(&p, 0x100000, 128));
        let mut count = 0u64;
        let mut avail = 0u64;
        gen_pool_for_each_chunk(&p, |ch| {
            count += 1;
            avail += ch.avail as u64;
        });
        assert_eq!(count, 2);
        assert_eq!(avail, 64);
        assert_eq!(gen_pool_avail(&p), 64);
        assert_eq!(gen_pool_size(&p), 256);
        gen_pool_free(&mut p, a, 64);
        gen_pool_free(&mut p, b, 64);
        gen_pool_free(&mut p, c, 64);
        // set_algo NULL -> first_fit
        gen_pool_set_algo(&mut p, Some(AlgoFn::BestFit), AlgoData::None);
        assert_eq!(p.algo, AlgoFn::BestFit);
        gen_pool_set_algo(&mut p, None, AlgoData::None);
        assert_eq!(p.algo, AlgoFn::FirstFit);
        gen_pool_destroy(p);
    }

    #[test]
    fn order_align_algo() {
        let mut p = mkpool(0, &[(0x100000, 0, 1024, 0)]);
        let pre = gen_pool_alloc(&mut p, 10);
        let oa = gen_pool_alloc_algo(&mut p, 100, AlgoFn::FirstFitOrderAlign, AlgoData::None);
        assert_ne!(oa, 0);
        assert_eq!((oa - 0x100000) % 128, 0);
        gen_pool_free(&mut p, pre, 10);
        gen_pool_free(&mut p, oa, 100);
        gen_pool_destroy(p);
    }
}
