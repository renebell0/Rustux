//! swap — anonymous-page swap-out/in on a RAM-backed swap device.
//!
//! Linux shape, Rustux scale: one active swap device (not
//! upstream's 32), swap entries carried in non-present
//! PTEs the way mm/swapfile.c encodes them, a clock (second-chance)
//! victim scan driven by the PTE ACCESSED bit, writeback into slots,
//! and swap-in on the #PF path.
//!
//! Backing store — read this before assuming capacity: the slots are
//! RAM frames, i.e. the zram model without compression. `swapon(path)`
//! validates a real swap area (SWAPSPACE2 magic, size sets the slot
//! count) but the file's bytes are never the store: a swapped-out
//! page lives in a buddy frame until it is swapped back in or
//! discarded. That makes the whole ABI real — swapon/swapoff,
//! MADV_PAGEOUT/COLD, mincore, /proc/meminfo + /proc/vmstat +
//! /proc/swaps, fork-shared slots — but it does NOT extend anonymous
//! capacity past RAM: evicting a page to a RAM slot frees no net
//! frame. Disk-backed writeback (a swapfile on a writable fs) needs
//! the ext-write rung first; the slot store is deliberately a small
//! boundary (`slot_alloc`/`slot_frame`/`slot_free`) so a block-backed
//! store can replace it without touching the PTE, fault, madvise or
//! fork paths.
//!
//! Swap-entry encoding (x86_64 PTE, our own layout — upstream packs
//! type+offset differently, the invariant is the same): bit 0 clear
//! (not present), bit 1 set (the marker that separates a swap entry
//! from a cleared PTE), slot index in bits 12..52. No other
//! non-present PTE in this kernel sets bit 1 — PROT_NONE leaves are
//! present, IDENT fills are present — so `e & 0x3 == 0x2` identifies
//! a swap entry exactly. Type is always 0 (one device).
//!
//! Lifetime: a slot's frame is freed when its refcount hits zero.
//! fork() copies a swap entry verbatim and bumps the refcount (the
//! shm-aliasing discipline); munmap/exec/exit free it through
//! unmap_page / free_user_mappings; MADV_DONTNEED discards it and
//! installs a fresh zeroed frame so the VMA stays mapped.
//!
//! Locking: every entry point runs under the BKL (syscall path and
//! the #PF path both hold it — the fault path takes it before
//! fault_signal). The static is therefore single-holder by
//! construction; there is no inner lock.

use crate::kalloc;

/// Swap-area magic: last 10 bytes of the first page, Linux's
/// SWAPSPACE2 (swapon(2) / mm/swapfile.c `SWAP-SPACE` lineage).
pub const SWAP_MAGIC: &[u8; 10] = b"SWAPSPACE2";

/// Slot ceiling: 1024 pages = 4 MiB of swap. The file size caps it
/// first (slots = file_pages - 1 header page), this is the hard cap.
pub const MAX_SWAP_SLOTS: usize = 1024;

/// PTE bit 1: the swap-entry marker (bit 0 clear = not present).
const SWP_MARK: u64 = 1 << 1;

/// True when `e` is a swap entry: not present, marker set, slot in
/// range. A cleared PTE (0) has the marker clear; every present
/// leaf has bit 0 set.
pub fn is_swap_entry(e: u64) -> bool {
    e & 0x3 == SWP_MARK && entry_slot(e) < MAX_SWAP_SLOTS as u32
}

/// Slot index carried by a swap entry (bits 12..52).
pub fn entry_slot(e: u64) -> u32 {
    (e >> 12) as u32
}

/// Encode `slot` as a non-present PTE.
pub fn entry_encode(slot: u32) -> u64 {
    ((slot as u64) << 12) | SWP_MARK
}

#[derive(Clone, Copy)]
struct Slot {
    /// Buddy frame holding the page bytes; 0 = slot free.
    frame: u64,
    /// PTEs referencing this slot (fork shares one slot).
    refs: u32,
}

const SLOT_EMPTY: Slot = Slot { frame: 0, refs: 0 };

struct SwapDev {
    active: bool,
    name: [u8; 256],
    name_len: usize,
    /// swapon(2) priority: low 15 flag bits, or -1 without PREFER.
    priority: i32,
    /// Slots the device offers (file pages minus the header page).
    total: u32,
    /// Slots currently holding a page.
    used: u32,
    /// /proc/vmstat pswpin / pswpout / pgmajfault (swap-in faults).
    pswpin: u64,
    pswpout: u64,
    majfault: u64,
    slots: [Slot; MAX_SWAP_SLOTS],
}

static mut SWAP: SwapDev = SwapDev {
    active: false,
    name: [0; 256],
    name_len: 0,
    priority: -1,
    total: 0,
    used: 0,
    pswpin: 0,
    pswpout: 0,
    majfault: 0,
    slots: [SLOT_EMPTY; MAX_SWAP_SLOTS],
};

fn dev() -> &'static mut SwapDev {
    // SAFETY: all callers run under the BKL, the single holder.
    unsafe { &mut *core::ptr::addr_of_mut!(SWAP) }
}

fn dev_ro() -> &'static SwapDev {
    // SAFETY: see dev().
    unsafe { &*core::ptr::addr_of!(SWAP) }
}

/// Is a swap device active?
pub fn active() -> bool {
    dev_ro().active
}

/// (total slots, used slots, pswpin, pswpout, swap-in major faults)
/// — the /proc/meminfo + /proc/vmstat feed.
pub fn stats() -> (u64, u64, u64, u64, u64) {
    let d = dev_ro();
    (
        d.total as u64,
        d.used as u64,
        d.pswpin,
        d.pswpout,
        d.majfault,
    )
}

/// Does the active device's path equal `name`? (swapoff matches by
/// path, like Linux.)
pub fn name_matches(name: &[u8]) -> bool {
    let d = dev_ro();
    d.active && d.name_len == name.len() && d.name[..d.name_len] == *name
}

/// Validate a swap-area image: at least a header page plus one slot
/// page, SWAPSPACE2 magic in the last 10 bytes of page 0. Returns
/// the slot count on success.
pub fn validate_header(data: &[u8]) -> Option<u32> {
    const PAGE: usize = 4096;
    if data.len() < 2 * PAGE {
        return None;
    }
    if &data[PAGE - 10..PAGE] != SWAP_MAGIC {
        return None;
    }
    let pages = (data.len() / PAGE) as u32;
    Some((pages - 1).min(MAX_SWAP_SLOTS as u32))
}

/// Activate the device. EBUSY when one is already active.
pub fn activate(name: &[u8], total_slots: u32, priority: i32) -> Result<(), u64> {
    const EBUSY: u64 = (-16i64) as u64;
    let d = dev();
    if d.active {
        return Err(EBUSY);
    }
    let n = name.len().min(d.name.len());
    d.name[..n].copy_from_slice(&name[..n]);
    d.name_len = n;
    d.priority = priority;
    d.total = total_slots;
    d.used = 0;
    d.active = true;
    Ok(())
}

/// Deactivate the device named `name`. EINVAL when no such device
/// is active; EBUSY while any slot still holds a page — the caller
/// (sys_swapoff) runs try_to_unuse first, so EBUSY here means an
/// entry the unuse walk could not reach, never a normal state.
pub fn deactivate(name: &[u8]) -> Result<(), u64> {
    const EINVAL: u64 = (-22i64) as u64;
    const EBUSY: u64 = (-16i64) as u64;
    let d = dev();
    if !d.active || d.name_len != name.len() || d.name[..d.name_len] != *name {
        return Err(EINVAL);
    }
    if d.used != 0 {
        return Err(EBUSY);
    }
    d.active = false;
    d.name_len = 0;
    d.total = 0;
    d.priority = -1;
    Ok(())
}

/// Allocate a slot and its backing frame (zeroed by alloc_frame).
/// None when the device is full or the buddy is out of frames —
/// the caller leaves the page resident.
pub fn slot_alloc() -> Option<u32> {
    let d = dev();
    if !d.active {
        return None;
    }
    for (i, s) in d.slots[..d.total as usize].iter_mut().enumerate() {
        if s.frame == 0 {
            let f = kalloc::alloc_frame()?;
            s.frame = f;
            s.refs = 1;
            d.used += 1;
            return Some(i as u32);
        }
    }
    None
}

/// Backing frame of `slot` (0 when the slot is free / out of range).
pub fn slot_frame(slot: u32) -> u64 {
    let d = dev_ro();
    d.slots.get(slot as usize).map(|s| s.frame).unwrap_or(0)
}

/// Bump a slot's refcount (fork copies the entry verbatim). No-op
/// on a free slot — a caller bug, never a panic.
pub fn slot_incref(slot: u32) {
    let d = dev();
    if let Some(s) = d.slots.get_mut(slot as usize) {
        if s.frame != 0 {
            s.refs = s.refs.saturating_add(1);
        }
    }
}

/// Drop one reference; frees the backing frame at zero. No-op on a
/// free slot or a zero refcount (double-free refused — the
/// CVE-2024-53105 bad_page class, applied to slots).
pub fn slot_free(slot: u32) {
    let d = dev();
    let Some(s) = d.slots.get_mut(slot as usize) else {
        return;
    };
    if s.frame == 0 || s.refs == 0 {
        return;
    }
    s.refs -= 1;
    if s.refs == 0 {
        let f = s.frame;
        s.frame = 0;
        d.used = d.used.saturating_sub(1);
        kalloc::free_frame(f);
    }
}

/// Counters: one page written out / read back in (a swap-in is also
/// a major fault — Linux counts it in pgmajfault).
pub fn count_swapout() {
    dev().pswpout += 1;
}

pub fn count_swapin() {
    let d = dev();
    d.pswpin += 1;
    d.majfault += 1;
}

/// /proc/swaps row fields for the active device, if any:
/// (name, total pages, used pages, priority).
pub fn swaps_row() -> Option<([u8; 256], usize, u64, u64, i32)> {
    let d = dev_ro();
    if !d.active {
        return None;
    }
    Some((
        d.name,
        d.name_len,
        d.total as u64,
        d.used as u64,
        d.priority,
    ))
}
