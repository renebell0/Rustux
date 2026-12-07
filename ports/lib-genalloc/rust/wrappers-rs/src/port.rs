//! Differential Rust port of the Linux kernel general-purpose pool
//! allocator: lib/genalloc.c core (through gen_pool_best_fit) plus the
//! lib/bitmap.c bitmap_find_next_zero_area_off and lib/find_bit.c /
//! include/linux/find.h helpers it depends on.
//!
//! Model notes:
//! - Chunk lists are `Vec<Chunk>` with index 0 = list head; list_add_rcu
//!   prepends, matching C's list order exactly (iteration order matters
//!   for digest parity).
//! - `start_addr`/`end_addr` are harness-assigned fake addresses; the
//!   chunk's `mem` Vec is the backing store dma_zalloc memsets.
//! - atomic_long_t avail is i64; all bit ops are single-threaded
//!   faithful ports (CAS loops collapse to check+op, which is exact
//!   because the search algorithms only return all-zero regions).

pub const BITS_PER_LONG: usize = 64;

pub type PhysAddr = u64;
pub type DmaAddr = u64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AlgoFn {
    FirstFit,
    FirstFitAlign,
    FixedAlloc,
    FirstFitOrderAlign,
    BestFit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AlgoData {
    None,
    Align(i32),
    Fixed(u64),
}

pub struct GenPool {
    pub min_alloc_order: i32,
    pub algo: AlgoFn,
    pub data: AlgoData,
    /// index 0 is the list head position; chunks[0..] are entries in
    /// list order (newest first, matching list_add_rcu prepend).
    pub chunks: Vec<Chunk>,
    pub name: u64, // always 0 in the harness; kept for layout fidelity
}

pub struct Chunk {
    pub phys_addr: PhysAddr,
    pub owner: u64,
    pub start_addr: u64,
    pub end_addr: u64,
    pub avail: i64,
    pub bits: Vec<u64>,
    /// backing store for the chunk's address range (dma_zalloc memset)
    pub mem: Vec<u8>,
}

pub fn chunk_size(chunk: &Chunk) -> u64 {
    chunk.end_addr - chunk.start_addr + 1
}

// ---------- bit helpers (lib/bitmap.c + find_bit.c/find.h) ----------

fn bitmap_first_word_mask(start: u64) -> u64 {
    !0u64 << (start & (BITS_PER_LONG as u64 - 1))
}

fn bitmap_last_word_mask(nbits: u64) -> u64 {
    !0u64 >> ((0u64.wrapping_sub(nbits)) & (BITS_PER_LONG as u64 - 1))
}

fn __ffs(word: u64) -> u64 {
    word.trailing_zeros() as u64
}

fn __fls(word: u64) -> u64 {
    (BITS_PER_LONG as u64 - 1) - (word.leading_zeros() as u64)
}

fn fls_long(l: u64) -> i32 {
    if l == 0 {
        0
    } else {
        (BITS_PER_LONG as i32) - (l.leading_zeros() as i32)
    }
}

fn roundup_pow_of_two(n: u64) -> u64 {
    1u64 << fls_long(n - 1)
}

fn round_down(x: u64, y: u64) -> u64 {
    x & !(y - 1)
}

fn kernel_align_mask(x: u64, mask: u64) -> u64 {
    (x + mask) & !mask
}

fn find_first_bit(addr: &[u64], size: u64) -> u64 {
    _find_first_bit(addr, size)
}

fn find_next_bit(addr: &[u64], size: u64, offset: u64) -> u64 {
    _find_next_bit(addr, size, offset)
}

fn find_next_zero_bit(addr: &[u64], size: u64, offset: u64) -> u64 {
    _find_next_zero_bit(addr, size, offset)
}

fn find_last_bit(addr: &[u64], size: u64) -> u64 {
    _find_last_bit(addr, size)
}

fn _find_first_bit(addr: &[u64], size: u64) -> u64 {
    let mut sz = size;
    let mut idx = 0usize;
    while (idx as u64) * (BITS_PER_LONG as u64) < sz {
        let val = addr[idx];
        if val != 0 {
            sz = ((idx as u64) * BITS_PER_LONG as u64 + __ffs(val)).min(sz);
            break;
        }
        idx += 1;
    }
    sz
}

fn _find_next_bit(addr: &[u64], nbits: u64, start: u64) -> u64 {
    find_next_impl(addr, nbits, start, false)
}

fn _find_next_zero_bit(addr: &[u64], nbits: u64, start: u64) -> u64 {
    find_next_impl(addr, nbits, start, true)
}

/// FIND_NEXT_BIT macro, verbatim control flow. `want_zero` selects
/// FETCH = ~addr[idx] (_find_next_zero_bit) vs addr[idx] (_find_next_bit);
/// MUNGE is nop for both. The first-word mask applies ONLY to the first
/// fetched word — later iterations use the full word (macro quirk).
fn find_next_impl(addr: &[u64], size: u64, start: u64, want_zero: bool) -> u64 {
    let mut sz = size;
    if start >= sz {
        return sz;
    }
    let fetch = |idx: u64| -> u64 {
        if want_zero {
            !addr[idx as usize]
        } else {
            addr[idx as usize]
        }
    };
    let mut idx = start / BITS_PER_LONG as u64;
    let mask = bitmap_first_word_mask(start);
    let mut tmp = fetch(idx) & mask;
    while tmp == 0 {
        if (idx + 1) * BITS_PER_LONG as u64 >= sz {
            return sz;
        }
        idx += 1;
        tmp = fetch(idx);
    }
    sz = (idx * BITS_PER_LONG as u64 + __ffs(tmp)).min(sz);
    sz
}

fn _find_last_bit(addr: &[u64], size: u64) -> u64 {
    if size != 0 {
        let mut val = bitmap_last_word_mask(size);
        let mut idx = (size - 1) / BITS_PER_LONG as u64;
        loop {
            val &= addr[idx as usize];
            if val != 0 {
                return idx * BITS_PER_LONG as u64 + __fls(val);
            }
            val = !0u64;
            if idx == 0 {
                break;
            }
            idx -= 1;
        }
    }
    size
}

/// bitmap_find_next_zero_area_off — verbatim from lib/bitmap.c.
pub fn bitmap_find_next_zero_area_off(
    map: &[u64],
    size: u64,
    mut start: u64,
    nr: u32,
    align_mask: u64,
    align_offset: u64,
) -> u64 {
    // for_each_clear_bit_from(start, map, size)
    loop {
        start = find_next_zero_bit(map, size, start);
        if start >= size {
            return size;
        }
        start = kernel_align_mask(start + align_offset, align_mask).wrapping_sub(align_offset);
        let end = start + nr as u64;
        if end > size {
            return size;
        }
        let off = round_down(start, BITS_PER_LONG as u64);
        let i = find_last_bit(&map[(start / BITS_PER_LONG as u64) as usize..], end - off) + off;
        if i >= end || i < start {
            return start;
        }
        start = i;
    }
}

pub fn bitmap_find_next_zero_area(
    map: &[u64],
    size: u64,
    start: u64,
    nr: u32,
    align_mask: u64,
) -> u64 {
    bitmap_find_next_zero_area_off(map, size, start, nr, align_mask, 0)
}

// ---------- genalloc.c bit ops ----------

/// set_bits_ll — returns -EBUSY(16) on conflict else 0. Single-threaded:
/// the CAS loop's first iteration always sees the same value.
fn set_bits_ll(addr: &mut u64, mask_to_set: u64) -> i32 {
    let val = *addr;
    if val & mask_to_set != 0 {
        return -16; // -EBUSY
    }
    *addr = val | mask_to_set;
    0
}

fn clear_bits_ll(addr: &mut u64, mask_to_clear: u64) -> i32 {
    let val = *addr;
    if (val & mask_to_clear) != mask_to_clear {
        return -16;
    }
    *addr = val & !mask_to_clear;
    0
}

/// bitmap_set_ll — returns remaining bits on conflict else 0.
fn bitmap_set_ll(map: &mut [u64], start: u64, mut nr: u64) -> u64 {
    let mut p = (start / BITS_PER_LONG as u64) as usize;
    let size = start + nr;
    let mut bits_to_set = BITS_PER_LONG as u64 - (start % BITS_PER_LONG as u64);
    let mut mask_to_set = bitmap_first_word_mask(start);

    while nr >= bits_to_set {
        if set_bits_ll(&mut map[p], mask_to_set) != 0 {
            return nr;
        }
        nr -= bits_to_set;
        bits_to_set = BITS_PER_LONG as u64;
        mask_to_set = !0u64;
        p += 1;
    }
    if nr != 0 {
        mask_to_set &= bitmap_last_word_mask(size);
        if set_bits_ll(&mut map[p], mask_to_set) != 0 {
            return nr;
        }
    }
    0
}

fn bitmap_clear_ll(map: &mut [u64], start: u64, mut nr: u64) -> u64 {
    let mut p = (start / BITS_PER_LONG as u64) as usize;
    let size = start + nr;
    let mut bits_to_clear = BITS_PER_LONG as u64 - (start % BITS_PER_LONG as u64);
    let mut mask_to_clear = bitmap_first_word_mask(start);

    while nr >= bits_to_clear {
        if clear_bits_ll(&mut map[p], mask_to_clear) != 0 {
            return nr;
        }
        nr -= bits_to_clear;
        bits_to_clear = BITS_PER_LONG as u64;
        mask_to_clear = !0u64;
        p += 1;
    }
    if nr != 0 {
        mask_to_clear &= bitmap_last_word_mask(size);
        if clear_bits_ll(&mut map[p], mask_to_clear) != 0 {
            return nr;
        }
    }
    0
}

// ---------- pool API ----------

pub fn gen_pool_create(min_alloc_order: i32, _nid: i32) -> GenPool {
    GenPool {
        min_alloc_order,
        algo: AlgoFn::FirstFit,
        data: AlgoData::None,
        chunks: Vec::new(),
        name: 0,
    }
}

/// gen_pool_add_owner. `virt` is the caller-chosen chunk base address;
/// `mem` is its backing store (csz bytes, pre-zeroed).
pub fn gen_pool_add_owner(
    pool: &mut GenPool,
    virt: u64,
    phys: PhysAddr,
    size: usize,
    _nid: i32,
    owner: u64,
) -> i32 {
    let nbits = (size as u64) >> pool.min_alloc_order as u32;
    let chunk = Chunk {
        phys_addr: phys,
        owner,
        start_addr: virt,
        end_addr: virt + size as u64 - 1,
        avail: size as i64,
        bits: vec![0u64; nbits.div_ceil(BITS_PER_LONG as u64) as usize],
        mem: vec![0u8; size],
    };
    // list_add_rcu prepends (insert after head => index 0)
    pool.chunks.insert(0, chunk);
    0
}

pub fn gen_pool_virt_to_phys(pool: &GenPool, addr: u64) -> PhysAddr {
    for chunk in &pool.chunks {
        if addr >= chunk.start_addr && addr <= chunk.end_addr {
            return chunk.phys_addr + (addr - chunk.start_addr);
        }
    }
    u64::MAX // (phys_addr_t)-1
}

/// gen_pool_destroy. BUG_ON(bit < end_bit) => panic if anything allocated.
pub fn gen_pool_destroy(pool: GenPool) {
    let order = pool.min_alloc_order;
    for chunk in &pool.chunks {
        let end_bit = chunk_size(chunk) >> order as u32;
        let bit = find_first_bit(&chunk.bits, end_bit);
        assert!(bit >= end_bit, "BUG_ON: gen_pool_destroy with live allocs");
    }
    // pool dropped here (chunks + mem freed)
}

#[allow(clippy::too_many_arguments)]
fn algo_dispatch(
    algo: AlgoFn,
    map: &[u64],
    size: u64,
    start: u64,
    nr: u32,
    data: AlgoData,
    pool_order: i32,
    start_addr: u64,
) -> u64 {
    match algo {
        AlgoFn::FirstFit => bitmap_find_next_zero_area(map, size, start, nr, 0),
        AlgoFn::FirstFitAlign => {
            let align = match data {
                AlgoData::Align(a) => a as u64,
                _ => 0,
            };
            let order = pool_order;
            let align_mask = ((align + (1u64 << order) - 1) >> order) - 1;
            let align_off = (start_addr & (align.wrapping_sub(1))) >> order;
            bitmap_find_next_zero_area_off(map, size, start, nr, align_mask, align_off)
        }
        AlgoFn::FixedAlloc => {
            let offset = match data {
                AlgoData::Fixed(o) => o,
                _ => 0,
            };
            let order = pool_order;
            let offset_bit = offset >> order as u32;
            // WARN_ON(cond) yields cond: misaligned offset returns size
            // (C prints a warning; the port stays silent — same control flow)
            if offset & ((1u64 << order) - 1) != 0 {
                return size;
            }
            let start_bit = bitmap_find_next_zero_area(map, size, start + offset_bit, nr, 0);
            if start_bit != offset_bit {
                size
            } else {
                start_bit
            }
        }
        AlgoFn::FirstFitOrderAlign => {
            let align_mask = roundup_pow_of_two(nr as u64) - 1;
            bitmap_find_next_zero_area(map, size, start, nr, align_mask)
        }
        AlgoFn::BestFit => {
            let mut start_bit = size;
            let mut len = size + 1;
            let mut index = bitmap_find_next_zero_area(map, size, start, nr, 0);
            while index < size {
                let next_bit = find_next_bit(map, size, index + nr as u64);
                if next_bit - index < len {
                    len = next_bit - index;
                    start_bit = index;
                    if len == nr as u64 {
                        return start_bit;
                    }
                }
                index = bitmap_find_next_zero_area(map, size, next_bit + 1, nr, 0);
            }
            start_bit
        }
    }
}

/// gen_pool_alloc_algo_owner. Returns chunk virt addr or 0.
pub fn gen_pool_alloc_algo_owner(
    pool: &mut GenPool,
    size: usize,
    algo: AlgoFn,
    data: AlgoData,
    owner: Option<&mut u64>,
) -> u64 {
    let mut owner = owner;
    if let Some(o) = owner.as_mut() {
        **o = 0;
    }
    if size == 0 {
        return 0;
    }
    let order = pool.min_alloc_order;
    let nbits = ((size as u64) + (1u64 << order) - 1) >> order as u32;

    // iterate chunks in list order; index loop needed for &mut bits access
    #[allow(clippy::needless_range_loop)]
    for ci in 0..pool.chunks.len() {
        // size > avail check: C compares size_t vs (u64)atomic_long_read
        if (size as u64) > (pool.chunks[ci].avail as u64) {
            continue;
        }
        let mut start_bit = 0u64;
        let end_bit = chunk_size(&pool.chunks[ci]) >> order as u32;
        loop {
            start_bit = algo_dispatch(
                algo,
                &pool.chunks[ci].bits,
                end_bit,
                start_bit,
                nbits as u32,
                data,
                order,
                pool.chunks[ci].start_addr,
            );
            if start_bit >= end_bit {
                break;
            }
            let mut remain = bitmap_set_ll(&mut pool.chunks[ci].bits, start_bit, nbits);
            if remain != 0 {
                remain = bitmap_clear_ll(&mut pool.chunks[ci].bits, start_bit, nbits - remain);
                assert_eq!(remain, 0, "BUG_ON clear_ll in alloc retry");
                continue; // goto retry — same start_bit, same result single-threaded
            }
            let addr = pool.chunks[ci].start_addr + (start_bit << order as u32);
            let charged = nbits << order as u32;
            pool.chunks[ci].avail -= charged as i64;
            if let Some(o) = owner.as_mut() {
                **o = pool.chunks[ci].owner;
            }
            return addr;
        }
    }
    0
}

pub fn gen_pool_alloc_algo(pool: &mut GenPool, size: usize, algo: AlgoFn, data: AlgoData) -> u64 {
    gen_pool_alloc_algo_owner(pool, size, algo, data, None)
}

pub fn gen_pool_alloc(pool: &mut GenPool, size: usize) -> u64 {
    let (a, d) = (pool.algo, pool.data);
    gen_pool_alloc_algo(pool, size, a, d)
}

/// gen_pool_dma_alloc_algo. Returns (vaddr, dma); vaddr==0 on failure.
pub fn gen_pool_dma_alloc_algo(
    pool: &mut GenPool,
    size: usize,
    dma: &mut DmaAddr,
    algo: AlgoFn,
    data: AlgoData,
) -> u64 {
    let vaddr = gen_pool_alloc_algo(pool, size, algo, data);
    if vaddr == 0 {
        return 0;
    }
    *dma = gen_pool_virt_to_phys(pool, vaddr);
    vaddr
}

pub fn gen_pool_dma_alloc(pool: &mut GenPool, size: usize, dma: &mut DmaAddr) -> u64 {
    let (a, d) = (pool.algo, pool.data);
    gen_pool_dma_alloc_algo(pool, size, dma, a, d)
}

pub fn gen_pool_dma_alloc_align(
    pool: &mut GenPool,
    size: usize,
    dma: &mut DmaAddr,
    align: i32,
) -> u64 {
    gen_pool_dma_alloc_algo(
        pool,
        size,
        dma,
        AlgoFn::FirstFitAlign,
        AlgoData::Align(align),
    )
}

/// gen_pool_dma_zalloc_algo — memsets the requested size at vaddr.
pub fn gen_pool_dma_zalloc_algo(
    pool: &mut GenPool,
    size: usize,
    dma: &mut DmaAddr,
    algo: AlgoFn,
    data: AlgoData,
) -> u64 {
    let vaddr = gen_pool_dma_alloc_algo(pool, size, dma, algo, data);
    if vaddr != 0 {
        // memset(vaddr, 0, size) into the chunk backing store
        for chunk in pool.chunks.iter_mut() {
            if vaddr >= chunk.start_addr && vaddr <= chunk.end_addr {
                let off = (vaddr - chunk.start_addr) as usize;
                chunk.mem[off..off + size].fill(0);
                break;
            }
        }
    }
    vaddr
}

pub fn gen_pool_dma_zalloc(pool: &mut GenPool, size: usize, dma: &mut DmaAddr) -> u64 {
    let (a, d) = (pool.algo, pool.data);
    gen_pool_dma_zalloc_algo(pool, size, dma, a, d)
}

/// gen_pool_free_owner. BUG() if addr not in any chunk -> panic.
pub fn gen_pool_free_owner(pool: &mut GenPool, addr: u64, size: usize, owner: Option<&mut u64>) {
    let mut owner = owner;
    if let Some(o) = owner.as_mut() {
        **o = 0;
    }
    let order = pool.min_alloc_order;
    let nbits = ((size as u64) + (1u64 << order) - 1) >> order as u32;
    for chunk in pool.chunks.iter_mut() {
        if addr >= chunk.start_addr && addr <= chunk.end_addr {
            assert!(
                addr + size as u64 - 1 <= chunk.end_addr,
                "BUG_ON: free overruns chunk"
            );
            let start_bit = (addr - chunk.start_addr) >> order as u32;
            let remain = bitmap_clear_ll(&mut chunk.bits, start_bit, nbits);
            assert_eq!(remain, 0, "BUG_ON clear_ll in free");
            let charged = nbits << order as u32;
            chunk.avail += charged as i64;
            if let Some(o) = owner.as_mut() {
                **o = chunk.owner;
            }
            return;
        }
    }
    panic!("BUG: gen_pool_free_owner addr not in pool");
}

pub fn gen_pool_free(pool: &mut GenPool, addr: u64, size: usize) {
    gen_pool_free_owner(pool, addr, size, None);
}

/// gen_pool_for_each_chunk — calls f for each chunk in list order.
pub fn gen_pool_for_each_chunk<F: FnMut(&Chunk)>(pool: &GenPool, mut f: F) {
    for chunk in &pool.chunks {
        f(chunk);
    }
}

pub fn gen_pool_has_addr(pool: &GenPool, start: u64, size: usize) -> bool {
    let end = start + size as u64 - 1;
    for chunk in &pool.chunks {
        if start >= chunk.start_addr && start <= chunk.end_addr && end <= chunk.end_addr {
            return true;
        }
    }
    false
}

pub fn gen_pool_avail(pool: &GenPool) -> usize {
    pool.chunks.iter().map(|c| c.avail as usize).sum()
}

pub fn gen_pool_size(pool: &GenPool) -> usize {
    pool.chunks.iter().map(|c| chunk_size(c) as usize).sum()
}

/// gen_pool_set_algo — NULL algo resets to FirstFit.
pub fn gen_pool_set_algo(pool: &mut GenPool, algo: Option<AlgoFn>, data: AlgoData) {
    pool.algo = algo.unwrap_or(AlgoFn::FirstFit);
    pool.data = data;
}
