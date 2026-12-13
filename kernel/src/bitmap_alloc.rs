//! `bitmap_{alloc,zalloc,free,devm_*}` — the kmalloc glue of
//! `lib/bitmap.c` (lines 753-816), adopted from `ports/bitmap-alloc`
//! where it is behavior-verified against the extracted C over the
//! recorded cases (run-579).
//!
//! ```c
//! unsigned long *bitmap_alloc(unsigned int nbits, gfp_t flags)
//! {
//!     return kmalloc_array(BITS_TO_LONGS(nbits), sizeof(unsigned long),
//!                          flags);
//! }
//! ```
//! and the `zalloc`/`_node`/`free`/`devm_*` siblings. The word count
//! comes from `klib::bitmap::bitmap_alloc_words` (the 64-bit-division
//! form — `BITS_TO_LONGS(u32::MAX)` is 67108864 words, not a wrap).
//!
//! Divergences from upstream, both pre-existing Rustux contracts:
//! - `bitmap_alloc(0, ...)` returns NULL here: `kalloc::kmalloc(0)`
//!   is NULL by design, while upstream hands back `ZERO_SIZE_PTR`.
//!   The boot selftest asserts the Rustux behaviour.
//! - `devm_*` runs on a minimal `Devm` action list, not on a
//!   `struct device`: Rustux has no device model yet. `Devm` is the
//!   action-list half of devm — registration, register-or-free on
//!   failure, and reverse-order release — ready to bind to a device
//!   handle when the driver model lands. `DEVM_MAX_ACTIONS` (64)
//!   matches the port harness's table.

use crate::kalloc::{kfree, kmalloc_array, kmalloc_array_node, __GFP_ZERO};
use klib::bitmap::{bitmap_alloc_words, ENOMEM};

/// `bitmap_alloc(nbits, flags)` — `kmalloc_array(BITS_TO_LONGS(nbits),
/// sizeof(unsigned long), flags)`. NULL on OOM or on a wrapping size.
pub fn bitmap_alloc(nbits: u32, flags: u32) -> *mut u64 {
    kmalloc_array(bitmap_alloc_words(nbits) as usize, 8, flags) as *mut u64
}

/// `bitmap_zalloc(nbits, flags)` — `bitmap_alloc(nbits, flags |
/// __GFP_ZERO)`.
pub fn bitmap_zalloc(nbits: u32, flags: u32) -> *mut u64 {
    bitmap_alloc(nbits, flags | __GFP_ZERO)
}

/// `bitmap_alloc_node(nbits, flags, node)` — the node is ignored on
/// UMA (see `kalloc::kmalloc_array_node`).
pub fn bitmap_alloc_node(nbits: u32, flags: u32, node: i32) -> *mut u64 {
    kmalloc_array_node(bitmap_alloc_words(nbits) as usize, 8, flags, node) as *mut u64
}

/// `bitmap_zalloc_node(nbits, flags, node)`.
pub fn bitmap_zalloc_node(nbits: u32, flags: u32, node: i32) -> *mut u64 {
    bitmap_alloc_node(nbits, flags | __GFP_ZERO, node)
}

/// `bitmap_free(bitmap)` — `kfree(bitmap)`. NULL is a no-op, exactly
/// once per allocation, same contract as Linux `kfree`.
///
/// # Safety
/// `bitmap` must be a pointer previously returned by `bitmap_alloc`
/// (or a `devm_*` sibling that has not been released yet), or NULL.
pub unsafe fn bitmap_free(bitmap: *const u64) {
    if bitmap.is_null() {
        return;
    }
    // SAFETY: the caller guarantees `bitmap` came from the bitmap
    // allocator; `kfree` validates the pointer and rejects foreign
    // addresses instead of freeing them.
    unsafe { kfree(bitmap as *mut u8) };
}

/// One registered devm action: the release callback plus its data.
#[derive(Clone, Copy)]
pub struct DevmAction {
    f: fn(*mut u8),
    data: *mut u8,
}

/// Minimal device-managed action list: the `struct device`-free half
/// of upstream devm. `release_all` runs the actions in reverse
/// registration order (upstream devm release order).
pub struct Devm {
    actions: [Option<DevmAction>; DEVM_MAX_ACTIONS],
    len: usize,
}

/// Maximum registered devm actions per device — matches the port
/// harness's table (`ports/bitmap-alloc/linux/device.h`).
pub const DEVM_MAX_ACTIONS: usize = 64;

impl Devm {
    /// An empty action list.
    pub const fn new() -> Self {
        Devm {
            actions: [None; DEVM_MAX_ACTIONS],
            len: 0,
        }
    }

    /// Registered actions (live bitmaps owned by this device).
    pub fn len(&self) -> usize {
        self.len
    }

    /// `devm_add_action_or_reset(dev, action, data)`: register, or —
    /// when the table is full — run the action immediately and return
    /// `-ENOMEM`, exactly like upstream.
    pub fn add_action_or_reset(&mut self, f: fn(*mut u8), data: *mut u8) -> i32 {
        if self.len >= DEVM_MAX_ACTIONS {
            f(data);
            return -ENOMEM;
        }
        self.actions[self.len] = Some(DevmAction { f, data });
        self.len += 1;
        0
    }

    /// Release every registered action, newest first. Idempotent:
    /// a released list is empty.
    pub fn release_all(&mut self) {
        while self.len > 0 {
            self.len -= 1;
            if let Some(a) = self.actions[self.len].take() {
                (a.f)(a.data);
            }
        }
    }
}

/// The `devm_bitmap_free` release action: `bitmap_free(data)`.
fn devm_bitmap_free(data: *mut u8) {
    // SAFETY: `data` is a bitmap pointer registered by
    // `devm_bitmap_alloc`, released exactly once by `release_all` (or
    // immediately by a failed `add_action_or_reset`).
    unsafe { bitmap_free(data as *const u64) };
}

/// `devm_bitmap_alloc(dev, nbits, flags)`: allocate, then register
/// the free action; if registration fails the bitmap is already freed
/// by `add_action_or_reset` and NULL is returned.
pub fn devm_bitmap_alloc(dev: &mut Devm, nbits: u32, flags: u32) -> *mut u64 {
    let bitmap = bitmap_alloc(nbits, flags);
    if bitmap.is_null() {
        return core::ptr::null_mut();
    }
    if dev.add_action_or_reset(devm_bitmap_free, bitmap as *mut u8) != 0 {
        return core::ptr::null_mut();
    }
    bitmap
}

/// `devm_bitmap_zalloc(dev, nbits, flags)`.
pub fn devm_bitmap_zalloc(dev: &mut Devm, nbits: u32, flags: u32) -> *mut u64 {
    devm_bitmap_alloc(dev, nbits, flags | __GFP_ZERO)
}

/// Boot selftest for the bitmap allocator glue: alloc/zalloc/node
/// variants, the zero-size and huge-request NULLs, `free(NULL)`, the
/// devm register/release cycle, and the devm table-full failure.
/// Every allocation is freed or released; the frame check accounts for
/// slab refills carving buddy pages (see step 9). Returns false on the
/// first failure, naming the step on the serial log.
pub fn bitmap_alloc_selftest() -> bool {
    // Failures name the step on the serial log, so a `false` is never
    // the only evidence (the first boot run failed silently).
    macro_rules! fail {
        ($step:expr) => {{
            crate::log::printk(format_args!(
                "rustux: bitmap_alloc_selftest: step {} failed",
                $step
            ));
            return false;
        }};
    }
    let f0 = crate::kalloc::free_frames();
    let s0 = crate::kalloc::slab_pages();
    // 1. alloc: non-null, two words writable with a pattern, freed.
    let p = bitmap_alloc(65, 0);
    if p.is_null() {
        fail!(1);
    }
    unsafe {
        p.write_volatile(0x0123_4567_89ab_cdef);
        p.add(1).write_volatile(0xfedc_ba98_7654_3210);
        if p.read_volatile() != 0x0123_4567_89ab_cdef
            || p.add(1).read_volatile() != 0xfedc_ba98_7654_3210
        {
            fail!(1);
        }
        bitmap_free(p);
    }
    // 2. zalloc: non-null, all zero, freed.
    let z = bitmap_zalloc(65, 0);
    if z.is_null() {
        fail!(2);
    }
    unsafe {
        if z.read_volatile() != 0 || z.add(1).read_volatile() != 0 {
            fail!(2);
        }
        bitmap_free(z);
    }
    // 3. node variants ignore the node (negative and absurd alike).
    let a = bitmap_alloc_node(129, 0, -1);
    let b = bitmap_zalloc_node(129, 0, 999);
    if a.is_null() || b.is_null() {
        fail!(3);
    }
    unsafe {
        bitmap_free(a);
        bitmap_free(b);
    }
    // 4. zero-size: Rustux kmalloc(0) is NULL by design — upstream
    // would hand back ZERO_SIZE_PTR. Documented divergence, asserted.
    if !bitmap_alloc(0, 0).is_null() {
        fail!(4);
    }
    // 5. huge request: 512 MiB can never satisfy the buddy allocator.
    if !bitmap_alloc(u32::MAX, 0).is_null() {
        fail!(5);
    }
    // 6. free(NULL) is a no-op.
    unsafe { bitmap_free(core::ptr::null()) };
    // 7. devm: register two, release frees both; alloc works after.
    let mut dev = Devm::new();
    let d1 = devm_bitmap_alloc(&mut dev, 65, 0);
    let d2 = devm_bitmap_zalloc(&mut dev, 65, 0);
    if d1.is_null() || d2.is_null() || dev.len() != 2 {
        fail!(7);
    }
    unsafe {
        if d2.read_volatile() != 0 {
            fail!(7);
        }
    }
    dev.release_all();
    if dev.len() != 0 {
        fail!(7);
    }
    let d3 = devm_bitmap_alloc(&mut dev, 65, 0);
    if d3.is_null() {
        fail!(7);
    }
    dev.release_all();
    // 8. devm overflow: the 65th registration fails cleanly (NULL,
    // table stays at 64, no leak — the bitmap is freed by the reset).
    let mut dev2 = Devm::new();
    for _ in 0..DEVM_MAX_ACTIONS {
        if devm_bitmap_alloc(&mut dev2, 1, 0).is_null() {
            fail!(8);
        }
    }
    if dev2.len() != DEVM_MAX_ACTIONS {
        fail!(8);
    }
    if !devm_bitmap_alloc(&mut dev2, 65, 0).is_null() {
        fail!(8);
    }
    if dev2.len() != DEVM_MAX_ACTIONS {
        fail!(8);
    }
    dev2.release_all();
    if dev2.len() != 0 {
        fail!(8);
    }
    // 9. frames: slab refills carve buddy pages that never return (by
    // design — `slab_pages` counts them), so the exact invariant is
    // free_frames + newly-carved-slab-pages == f0. The first version of
    // this check compared free_frames to f0 directly and failed on
    // first boot: steps 1-3 touch the cold 32/64-byte classes.
    if crate::kalloc::free_frames() + (crate::kalloc::slab_pages() - s0) != f0 {
        fail!(9);
    }
    true
}
