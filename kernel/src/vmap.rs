//! vmap — kernel virtual band backing large allocations with order-0
//! frames (run-676).
//!
//! Large contiguous kmalloc requests (vfile data up to 96 MiB) need
//! order-N buddy blocks that fragmentation makes unavailable long
//! before memory actually runs out. This band gives such users a
//! contiguous KERNEL virtual range backed page-by-page by order-0
//! frames — the same trick as Linux's vmalloc, and the reason no
//! consumer of the allocation can tell the difference.
//!
//! Layout: one PML4 slot in the kernel-shared band (256..512) right
//! after the physmap slots, installed in the boot pml4 BEFORE the
//! first task copies kernel slots — every task pml4 therefore names
//! the same PDPT frame, so PTEs populated at runtime are visible
//! under every cr3 with no per-task work. Entries are supervisor-only
//! (no USER bit) and NX, like the physmap.
//!
//! TLB discipline: unmaps clear PTEs then reload the LOCAL cr3 and
//! bump VGEN; every outermost BKL acquisition re-syncs cr3 when the
//! cpu's seen generation is stale. Sound because unmap itself runs
//! under the BKL: once a cpu holds the lock no unmap can interleave,
//! and any unmap that completed before the acquire is covered by the
//! generation check. The band's PTEs never carry the G bit, so a cr3
//! reload evicts them.

use crate::{kalloc, mm};
use core::sync::atomic::{AtomicU64, Ordering};

/// Unmap generation — bumped after each teardown once the local cr3
/// is already reloaded. BKL acquisition compares per-cpu state.
pub static VGEN: AtomicU64 = AtomicU64::new(0);

/// Band geometry — set once at init.
static mut VB_BASE: u64 = 0; // first usable VA in the band
static mut VB_PDPT: u64 = 0; // phys of the shared pdpt frame

/// Free-extent table in 4 KiB pages relative to VB_BASE. First-fit
/// with coalescing; 384 entries is far past vfile-count pressures
/// (a free extent is only consumed by fragmentation of the band).
const MAX_EXT: usize = 384;
static mut EXT: [(u64, u64); MAX_EXT] = [(0, 0); MAX_EXT];

/// 512 GiB slot in 4 KiB pages.
const BAND_PAGES: u64 = 1 << 27;

const PRESENT: u64 = 1;
const RW: u64 = 1 << 1;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000f_ffff_ffff_f000;

#[inline]
unsafe fn w64(phys: u64, v: u64) {
    // SAFETY: phys names a table frame the vmap layer owns.
    unsafe { (mm::pmap(phys) as *mut u64).write_volatile(v) };
}

#[inline]
unsafe fn r64(phys: u64) -> u64 {
    // SAFETY: phys names a table frame the vmap layer owns.
    unsafe { (mm::pmap(phys) as *const u64).read_volatile() }
}

/// Install the band. `slot` is the PML4 index just past the physmap
/// span; must run before the first task copies kernel slots and after
/// kalloc is live (the pdpt is a buddy frame).
pub fn init(slot: u64) {
    // Slot 511's band end wraps past the canonical boundary (and
    // slot 512 would write past the pml4 frame entirely) — memory
    // maps past ~128 TiB push the physmap span that high. Degrade
    // to disabled rather than corrupt tables: vfile backing falls
    // back to contiguous kmalloc there.
    if slot > 510 {
        return;
    }
    let Some(pdpt) = kalloc::alloc_frame() else {
        return; // OOM at boot — vmap stays disabled, alloc falls back
    };
    unsafe {
        for i in 0..512u64 {
            w64(pdpt + i * 8, 0);
        }
        // The boot pml4 is identity/physmap-reachable here; write the
        // slot through the physmap like every other table edit.
        let kp = mm::kernel_pml4();
        w64(kp + slot * 8, pdpt | PRESENT | RW);
        *core::ptr::addr_of_mut!(VB_PDPT) = pdpt;
        *core::ptr::addr_of_mut!(VB_BASE) = 0xffff_0000_0000_0000 + (slot << 39);
        // One free extent covering the whole band.
        (*core::ptr::addr_of_mut!(EXT))[0] = (0, BAND_PAGES);
    }
}

/// True once init succeeded — callers fall back to plain kmalloc.
pub fn live() -> bool {
    unsafe { *core::ptr::addr_of!(VB_PDPT) != 0 }
}

/// Take `pages` from the free-extent list: first fit, split the
/// remainder. Returns the page offset into the band.
fn ext_take(pages: u64) -> Option<u64> {
    let ex = unsafe { &mut *core::ptr::addr_of_mut!(EXT) };
    for e in ex.iter_mut() {
        if e.1 >= pages && e.1 != 0 {
            let at = e.0;
            if e.1 == pages {
                e.1 = 0;
                e.0 = 0;
            } else {
                e.0 += pages;
                e.1 -= pages;
            }
            return Some(at);
        }
    }
    None
}

/// Return `pages` at `at` to the free list, coalescing neighbors.
fn ext_give(at: u64, pages: u64) {
    let ex = unsafe { &mut *core::ptr::addr_of_mut!(EXT) };
    // Insert sorted, then merge — the list is tiny.
    let mut slot = None;
    for (i, e) in ex.iter().enumerate() {
        if e.1 == 0 {
            slot = Some(i);
            break;
        }
    }
    let Some(i) = slot else {
        return; // table-full leak of VA only — frames already freed
    };
    ex[i] = (at, pages);
    // Sort by start (insertion — the list is tiny, no_std has no
    // slice sort) then coalesce adjacents.
    for i in 1..MAX_EXT {
        let mut j = i;
        while j > 0 {
            let ka = if ex[j].1 == 0 { u64::MAX } else { ex[j].0 };
            let kb = if ex[j - 1].1 == 0 { u64::MAX } else { ex[j - 1].0 };
            if ka < kb {
                ex.swap(j, j - 1);
                j -= 1;
            } else {
                break;
            }
        }
    }
    let mut out = 0usize;
    for i in 0..MAX_EXT {
        if ex[i].1 == 0 {
            break;
        }
        if out > 0 {
            let (ps, pl) = ex[out - 1];
            if ps + pl == ex[i].0 {
                ex[out - 1].1 += ex[i].1;
                ex[i] = (0, 0);
                continue;
            }
        }
        if out != i {
            ex[out] = ex[i];
            ex[i] = (0, 0);
        }
        out += 1;
    }
}

/// Wire one PTE for band page `pgoff` -> `phys`, creating PD/PT
/// tables on demand. Table frames are never reclaimed (bounded by
/// the band's high-water mark at 1 frame per 2 MiB / 1 GiB).
/// Returns false when table allocation fails — the caller rolls back.
unsafe fn map_one(pgoff: u64, phys: u64) -> bool {
    let pdpt = unsafe { *core::ptr::addr_of!(VB_PDPT) };
    let i3 = (pgoff >> 18) & 0x1ff;
    let i2 = (pgoff >> 9) & 0x1ff;
    let i1 = pgoff & 0x1ff;
    unsafe {
        let mut e3 = r64(pdpt + i3 * 8);
        if e3 & PRESENT == 0 {
            let Some(pd) = kalloc::alloc_frame() else { return false };
            for i in 0..512u64 {
                w64(pd + i * 8, 0);
            }
            e3 = pd | PRESENT | RW;
            w64(pdpt + i3 * 8, e3);
        }
        let pd = e3 & ADDR;
        let mut e2 = r64(pd + i2 * 8);
        if e2 & PRESENT == 0 {
            let Some(pt) = kalloc::alloc_frame() else { return false };
            for i in 0..512u64 {
                w64(pt + i * 8, 0);
            }
            e2 = pt | PRESENT | RW;
            w64(pd + i2 * 8, e2);
        }
        let pt = e2 & ADDR;
        w64(pt + i1 * 8, phys | PRESENT | RW | NX);
    }
    true
}

/// Read the phys a band page's PTE names — 0 when unmapped at any
/// level. Shared by free() and the alloc rollback.
fn pte_phys(pg: u64) -> u64 {
    let pdpt = unsafe { *core::ptr::addr_of!(VB_PDPT) };
    unsafe {
        let e3 = r64(pdpt + ((pg >> 18) & 0x1ff) * 8);
        if e3 & PRESENT == 0 {
            return 0;
        }
        let e2 = r64((e3 & ADDR) + ((pg >> 9) & 0x1ff) * 8);
        if e2 & PRESENT == 0 {
            return 0;
        }
        r64((e2 & ADDR) + (pg & 0x1ff) * 8) & ADDR
    }
}

/// Clear the PTE for band page `pgoff` — tables stay behind.
unsafe fn unmap_one(pgoff: u64) {
    let pdpt = unsafe { *core::ptr::addr_of!(VB_PDPT) };
    let i3 = (pgoff >> 18) & 0x1ff;
    let i2 = (pgoff >> 9) & 0x1ff;
    let i1 = pgoff & 0x1ff;
    unsafe {
        let e3 = r64(pdpt + i3 * 8);
        if e3 & PRESENT == 0 {
            return;
        }
        let e2 = r64((e3 & ADDR) + i2 * 8);
        if e2 & PRESENT == 0 {
            return;
        }
        w64((e2 & ADDR) + i1 * 8, 0);
    }
}

/// Does `p` name a band allocation? Free paths dispatch on this —
/// vfile buffers are kmalloc'd below the size cut and vmapped above.
pub fn owns(p: *mut u8) -> bool {
    if !live() || p.is_null() {
        return false;
    }
    let base = unsafe { *core::ptr::addr_of!(VB_BASE) };
    let a = p as u64;
    a >= base && a < base + BAND_PAGES * mm::PAGE
}

/// Allocate `pages` order-0 frames behind a contiguous kernel VA.
/// Returns the VA or null. Every frame is independently allocated —
/// fragmentation cannot fail this the way order-N buddy blocks fail;
/// only genuine exhaustion can.
pub fn alloc(pages: u64) -> *mut u8 {
    if pages == 0 || !live() {
        return core::ptr::null_mut();
    }
    let Some(at) = ext_take(pages) else {
        return core::ptr::null_mut();
    };
    let base = unsafe { *core::ptr::addr_of!(VB_BASE) };
    let mut done = 0u64;
    let mut fail = false;
    while done < pages {
        let Some(f) = kalloc::alloc_frame() else {
            fail = true;
            break;
        };
        // SAFETY: the frame is freshly owned — zero through physmap so
        // no stale bytes leak into the new allocation.
        unsafe {
            core::ptr::write_bytes(mm::pmap(f) as *mut u8, 0, mm::PAGE as usize);
        }
        if !unsafe { map_one(at + done, f) } {
            kalloc::free_frame(f);
            fail = true;
            break;
        }
        done += 1;
    }
    if fail {
        // Roll back everything mapped so far — the PTE still names
        // each frame, same as the free path.
        let mut i = 0u64;
        while i < done {
            let phys = pte_phys(at + i);
            unsafe { unmap_one(at + i) };
            if phys != 0 {
                kalloc::free_frame(phys);
            }
            i += 1;
        }
        ext_give(at, pages);
        return core::ptr::null_mut();
    }
    (base + at * mm::PAGE) as *mut u8
}

/// Return fully-empty PT/PD table frames overlapping `[at, at+pages)`
/// to the buddy. The zero-leaf frame invariant is structural — a
/// shared PT with a live neighbor simply never scans empty. Runs
/// after the PTE sweep, so the scan cost is proportional to the
/// allocation's table footprint, not the band's.
fn reclaim_tables(at: u64, pages: u64) {
    let pdpt = unsafe { *core::ptr::addr_of!(VB_PDPT) };
    if pdpt == 0 {
        return;
    }
    // Walk PT-granule chunks covering the range. Each PT holds 512
    // leaf entries; the band-relative chunk index is pg >> 9.
    let end = at + pages;
    let mut chunk = at >> 9;
    while chunk << 9 < end {
        let i3 = (chunk >> 9) & 0x1ff;
        let i2 = chunk & 0x1ff;
        unsafe {
            let e3 = r64(pdpt + i3 * 8);
            if e3 & PRESENT != 0 {
                let pd = e3 & ADDR;
                let e2 = r64(pd + i2 * 8);
                if e2 & PRESENT != 0 {
                    let pt = e2 & ADDR;
                    let mut empty = true;
                    for i in 0..512u64 {
                        if r64(pt + i * 8) & PRESENT != 0 {
                            empty = false;
                            break;
                        }
                    }
                    if empty {
                        w64(pd + i2 * 8, 0);
                        kalloc::free_frame(pt);
                        // One level up: the PD itself may now be bare.
                        let mut pd_empty = true;
                        for i in 0..512u64 {
                            if r64(pd + i * 8) & PRESENT != 0 {
                                pd_empty = false;
                                break;
                            }
                        }
                        if pd_empty {
                            w64(pdpt + i3 * 8, 0);
                            kalloc::free_frame(pd);
                        }
                    }
                }
            }
        }
        chunk += 1;
    }
}

/// Tear down a band allocation: clear PTEs, free frames, return the
/// VA extent. Ordering is the TLB contract: entries die before the
/// frames do, the local cr3 reload flushes this cpu's translations,
/// and only then does VGEN advertise the change to every other cpu's
/// next BKL acquire.
pub fn free(p: *mut u8, pages: u64) {
    if p.is_null() || pages == 0 {
        return;
    }
    // A bad caller (non-band or misaligned base) must not insert
    // overlapping free extents — two live allocations aliasing band
    // VA is worse than leaking the extent.
    if !owns(p) || p as u64 & (mm::PAGE - 1) != 0 {
        return;
    }
    let base = unsafe { *core::ptr::addr_of!(VB_BASE) };
    let at = (p as u64 - base) / mm::PAGE;
    for i in 0..pages {
        let pg = at + i;
        let phys = pte_phys(pg);
        unsafe { unmap_one(pg) };
        if phys != 0 {
            kalloc::free_frame(phys);
        }
    }
    ext_give(at, pages);
    reclaim_tables(at, pages);
    // Flush this cpu, then publish. Reload, not per-page invlpg: big
    // files make page-count flushes the expensive shape, and a full
    // reload costs one mov here.
    mm::reload_cr3();
    VGEN.fetch_add(1, Ordering::SeqCst);
}
