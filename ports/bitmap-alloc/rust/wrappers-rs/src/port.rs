//! The Rust port of `wrappers.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Faithful port of the `bitmap_{alloc,zalloc,free,devm_*}` glue in
//! `bitmap_alloc.c` (lib/bitmap.c lines 753-816), driven through the same
//! scalar wrappers as the C side. `unsigned long` = u64 (LP64),
//! `unsigned int` = u32, `gfp_t` = u32, `int` = i32.
//!
//! Model boundary (documented, same as the C harness): `malloc`/`free`
//! themselves are the host's — the ported logic is the glue around
//! them: the `BITS_TO_LONGS(nbits)` word count, `__GFP_ZERO`
//! propagation, `kmalloc_array` overflow -> NULL, the node argument
//! ignored on UMA, devm register-or-free-on-failure, and devm release
//! running every registered action. Allocations are `Box<[u64]>`
//! (owned word arrays); `bitmap_free` is a drop.
//!
//! The 1 MiB `MODEL_MAX_BYTES` cap mirrors the C shim's harness bound
//! (`linux/slab.h`): requests above it return NULL on both sides instead
//! of overcommitting host memory. Upstream's behaviour at those sizes is
//! "NULL on OOM".
//!
//! `BITS_TO_LONGS` runs in 64-bit: `BITS_PER_TYPE(long)` is `size_t`, so
//! the `u32` nbits promotes and `BITS_TO_LONGS(UINT_MAX)` is 67108864
//! words (512 MiB), not a wrap to 0 — verified against the C shim before
//! this port was written (see `wrap_bitmap_alloc_edge`).

#![forbid(unsafe_code)]
// pub fn names mirror the wrappers.c export names verbatim.
#![allow(non_snake_case)]

use std::sync::{LazyLock, Mutex};

/// `__GFP_ZERO` (linux/slab.h shim; upstream gfp_types.h value).
const GFP_ZERO: u64 = 0x8000;
/// Harness model bound, identical to the C shim's `MODEL_MAX_BYTES`.
const MODEL_MAX_BYTES: u64 = 1 << 20;
/// `DEVM_MAX_ACTIONS` (linux/device.h shim).
const DEVM_MAX_ACTIONS: usize = 64;

// ---- harness mirror --------------------------------------------------------

fn xs64(r: &mut u64) -> u64 {
    let mut x = *r;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *r = x;
    x.wrapping_mul(2685821657736338717)
}

fn iabs(v: i64) -> u64 {
    v.unsigned_abs()
}

fn nbits_of(v: i64) -> u32 {
    (iabs(v) % 513) as u32
}

/// `BITS_TO_LONGS(nr)` — 64-bit division, exactly like the C macro:
/// `BITS_PER_TYPE(long)` is `size_t`, so the `u32` nbits promotes.
fn bits_to_longs(nbits: u32) -> u64 {
    (nbits as u64).div_ceil(64)
}

fn poke(words: &mut [u64], seed: u64) -> bool {
    let mut r = seed | 1;
    for w in words.iter_mut() {
        *w = xs64(&mut r);
    }
    let mut r = seed | 1;
    for w in words.iter() {
        if *w != xs64(&mut r) {
            return false;
        }
    }
    true
}

fn all_zero(words: &[u64]) -> bool {
    words.iter().all(|&w| w == 0)
}

/// `kmalloc_array(n, size, flags)` over the host heap: overflow or
/// above the model cap -> `None`; `__GFP_ZERO` -> zeroed words.
/// (Zeroing is unconditional in this model: the harness only observes
/// the zeroed result for zalloc, never uninitialized bytes.)
fn kmalloc_array(n: u64, size: u64, _flags: u64) -> Option<Box<[u64]>> {
    if size != 0 && n > u64::MAX / size {
        return None;
    }
    let bytes = n * size;
    if bytes > MODEL_MAX_BYTES {
        return None;
    }
    // n counts u64 words (the only caller passes size == 8); the byte
    // cap above bounds n to 131072 words, so the cast cannot truncate.
    Some(vec![0u64; n as usize].into_boxed_slice())
}

/// `bitmap_alloc(nbits, flags)` — `kmalloc_array(BITS_TO_LONGS(nbits),
/// sizeof(unsigned long), flags)`.
fn bitmap_alloc(nbits: u32, flags: u64) -> Option<Box<[u64]>> {
    kmalloc_array(bits_to_longs(nbits), 8, flags)
}

/// `bitmap_zalloc(nbits, flags)` — `bitmap_alloc(nbits, flags | __GFP_ZERO)`.
fn bitmap_zalloc(nbits: u32, flags: u64) -> Option<Box<[u64]>> {
    bitmap_alloc(nbits, flags | GFP_ZERO)
}

/// `bitmap_alloc_node` — the node is ignored on UMA, exactly like the
/// C shim's `kmalloc_array_node`.
fn bitmap_alloc_node(nbits: u32, flags: u64, _node: i64) -> Option<Box<[u64]>> {
    bitmap_alloc(nbits, flags)
}

fn bitmap_zalloc_node(nbits: u32, flags: u64, _node: i64) -> Option<Box<[u64]>> {
    bitmap_zalloc(nbits, flags)
}

/// `bitmap_free` — dropping the owned box. `None` (the NULL case) is a
/// no-op, like `kfree(NULL)`.
fn bitmap_free(_b: Option<Box<[u64]>>) {}

// ---- devm model ------------------------------------------------------------
//
// Mirrors the C shim's static action table (`linux/device.h`): at most
// 64 registered actions; each action owns its bitmap and release runs
// every action in reverse registration order (upstream devm release
// order). `devm_add_action_or_reset` failing means the action runs
// immediately — here the caller just drops the bitmap and the table
// keeps its 64 entries.

struct Devm {
    actions: Vec<Box<[u64]>>,
}

impl Devm {
    fn new() -> Self {
        Devm {
            actions: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.actions.len()
    }

    fn release_all(&mut self) {
        while self.actions.pop().is_some() {}
    }

    /// `devm_bitmap_alloc` body: allocate, then register the free action.
    /// `None` covers both the allocation failure and the registration
    /// failure (the bitmap is freed either way, like the C code where
    /// `devm_add_action_or_reset` runs the action on failure and the
    /// caller returns NULL). On success returns the table index, so the
    /// caller can still observe the words before release.
    fn devm_bitmap_alloc(&mut self, nbits: u32, flags: u64) -> Option<usize> {
        let b = bitmap_alloc(nbits, flags)?;
        if self.actions.len() >= DEVM_MAX_ACTIONS {
            return None; // b drops here: the action runs immediately.
        }
        self.actions.push(b);
        Some(self.actions.len() - 1)
    }

    fn devm_bitmap_zalloc(&mut self, nbits: u32, flags: u64) -> Option<usize> {
        self.devm_bitmap_alloc(nbits, flags | GFP_ZERO)
    }
}

static DEVM: LazyLock<Mutex<Devm>> = LazyLock::new(|| Mutex::new(Devm::new()));

// ---- digests (identical packing to wrappers.c) -----------------------------

fn alloc_digest(ok: bool, nw: u64, poke_ok: bool) -> u64 {
    (ok as u64) | (nw << 1) | ((poke_ok as u64) << 33)
}

// ---- wrappers --------------------------------------------------------------

/// Port of `uint64_t wrap_bitmap_alloc(int64_t a, uint64_t flags)` (`wrappers.c:109`).
pub fn wrap_bitmap_alloc(a: i64, flags: u64) -> u64 {
    let n = nbits_of(a);
    let nw = bits_to_longs(n);
    let mut p = bitmap_alloc(n, flags);
    let ok = p.is_some();
    let pk = match p.as_mut() {
        Some(b) => poke(b, a as u64),
        None => false,
    };
    bitmap_free(p);
    alloc_digest(ok, nw, pk)
}

/// Port of `uint64_t wrap_bitmap_zalloc(int64_t a, uint64_t flags)` (`wrappers.c:121`).
pub fn wrap_bitmap_zalloc(a: i64, flags: u64) -> u64 {
    let n = nbits_of(a);
    let nw = bits_to_longs(n);
    let mut p = bitmap_zalloc(n, flags);
    let ok = p.is_some();
    let az = match p.as_ref() {
        Some(b) => all_zero(b),
        None => false,
    };
    let pk = match p.as_mut() {
        Some(b) => poke(b, a as u64),
        None => false,
    };
    bitmap_free(p);
    alloc_digest(ok, nw, pk) | ((az as u64) << 34)
}

/// Port of `uint64_t wrap_bitmap_alloc_node(int64_t a, uint64_t flags, int64_t node)` (`wrappers.c:134`).
pub fn wrap_bitmap_alloc_node(a: i64, flags: u64, node: i64) -> u64 {
    let n = nbits_of(a);
    let nw = bits_to_longs(n);
    let mut p = bitmap_alloc_node(n, flags, node);
    let ok = p.is_some();
    let pk = match p.as_mut() {
        Some(b) => poke(b, a as u64),
        None => false,
    };
    bitmap_free(p);
    alloc_digest(ok, nw, pk)
}

/// Port of `uint64_t wrap_bitmap_zalloc_node(int64_t a, uint64_t flags, int64_t node)` (`wrappers.c:148`).
pub fn wrap_bitmap_zalloc_node(a: i64, flags: u64, node: i64) -> u64 {
    let n = nbits_of(a);
    let nw = bits_to_longs(n);
    let mut p = bitmap_zalloc_node(n, flags, node);
    let ok = p.is_some();
    let az = match p.as_ref() {
        Some(b) => all_zero(b),
        None => false,
    };
    let pk = match p.as_mut() {
        Some(b) => poke(b, a as u64),
        None => false,
    };
    bitmap_free(p);
    alloc_digest(ok, nw, pk) | ((az as u64) << 34)
}

/// Port of `uint64_t wrap_bitmap_free_null(int64_t seed)` (`wrappers.c:161`).
pub fn wrap_bitmap_free_null(seed: i64) -> u64 {
    let _ = seed;
    bitmap_free(None);
    1
}

/// Port of `uint64_t wrap_bitmap_free_seq(int64_t seed)` (`wrappers.c:171`).
pub fn wrap_bitmap_free_seq(seed: i64) -> u64 {
    let k = 1 + ((iabs(seed) % 8) as usize);
    let mut slots: Vec<Option<Box<[u64]>>> = Vec::with_capacity(k);
    let mut all_ok = true;
    for i in 0..k {
        let n = nbits_of(seed + (i as i64) * 37);
        let b = bitmap_alloc(n, 0);
        if b.is_none() {
            all_ok = false;
        }
        slots.push(b);
    }
    if iabs(seed) & 1 == 1 {
        while let Some(b) = slots.pop() {
            bitmap_free(b);
        }
    } else {
        for b in slots.into_iter() {
            bitmap_free(b);
        }
    }
    let mut probe_ok = false;
    if let Some(mut p) = bitmap_alloc(128, 0) {
        probe_ok = poke(&mut p, seed as u64);
        bitmap_free(Some(p));
    }
    (all_ok as u64) | ((k as u64) << 1) | ((probe_ok as u64) << 9)
}

/// Port of `uint64_t wrap_devm_bitmap_alloc(int64_t a, uint64_t flags)` (`wrappers.c:202`).
pub fn wrap_devm_bitmap_alloc(a: i64, flags: u64) -> u64 {
    let n = nbits_of(a);
    let nw = bits_to_longs(n);
    let mut devm = DEVM.lock().unwrap_or_else(|e| e.into_inner());
    devm.release_all();
    let idx = devm.devm_bitmap_alloc(n, flags);
    let ok = idx.is_some();
    let na1 = devm.len();
    devm.release_all();
    let na0 = devm.len();
    (ok as u64) | (nw << 1) | (((na1 == 1) as u64) << 33) | (((na0 == 0) as u64) << 34)
}

/// Port of `uint64_t wrap_devm_bitmap_zalloc(int64_t a, uint64_t flags)` (`wrappers.c:217`).
pub fn wrap_devm_bitmap_zalloc(a: i64, flags: u64) -> u64 {
    let n = nbits_of(a);
    let nw = bits_to_longs(n);
    let mut devm = DEVM.lock().unwrap_or_else(|e| e.into_inner());
    devm.release_all();
    let idx = devm.devm_bitmap_zalloc(n, flags);
    let ok = idx.is_some();
    let az = match idx {
        Some(i) => all_zero(&devm.actions[i]),
        None => false,
    };
    let na1 = devm.len();
    devm.release_all();
    let na0 = devm.len();
    (ok as u64)
        | (nw << 1)
        | (((na1 == 1) as u64) << 33)
        | (((na0 == 0) as u64) << 34)
        | ((az as u64) << 35)
}

/// Port of `uint64_t wrap_devm_overflow(int64_t a, uint64_t flags)` (`wrappers.c:240`).
pub fn wrap_devm_overflow(a: i64, flags: u64) -> u64 {
    let n = nbits_of(a);
    let mut devm = DEVM.lock().unwrap_or_else(|e| e.into_inner());
    devm.release_all();
    let mut filled = 0;
    for _ in 0..DEVM_MAX_ACTIONS {
        if devm.devm_bitmap_alloc(1, 0).is_some() {
            filled += 1;
        }
    }
    let last_null = devm.devm_bitmap_alloc(n, flags).is_none();
    let na64 = devm.len();
    devm.release_all();
    let na0 = devm.len();
    ((filled == DEVM_MAX_ACTIONS) as u64)
        | ((last_null as u64) << 1)
        | (((na64 == 64) as u64) << 2)
        | (((na0 == 0) as u64) << 3)
}

/// Port of `uint64_t wrap_bitmap_alloc_edge(int64_t nbits_raw, uint64_t flags)` (`wrappers.c:266`).
pub fn wrap_bitmap_alloc_edge(nbits_raw: i64, flags: u64) -> u64 {
    let n = nbits_raw as u32;
    let nw = bits_to_longs(n);
    let mut p = bitmap_alloc(n, flags);
    let ok = p.is_some();
    let pk = match p.as_mut() {
        Some(b) => poke(b, nbits_raw as u64),
        None => false,
    };
    bitmap_free(p);
    alloc_digest(ok, nw, pk)
}

/// Port of `uint64_t wrap_bitmap_zalloc_edge(int64_t nbits_raw, uint64_t flags)` (`wrappers.c:278`).
pub fn wrap_bitmap_zalloc_edge(nbits_raw: i64, flags: u64) -> u64 {
    let n = nbits_raw as u32;
    let nw = bits_to_longs(n);
    let mut p = bitmap_zalloc(n, flags);
    let ok = p.is_some();
    let az = match p.as_ref() {
        Some(b) => all_zero(b),
        None => false,
    };
    let pk = match p.as_mut() {
        Some(b) => poke(b, nbits_raw as u64),
        None => false,
    };
    bitmap_free(p);
    alloc_digest(ok, nw, pk) | ((az as u64) << 34)
}
