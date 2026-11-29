//! rand — ChaCha20 CSPRNG seeded from RDRAND at boot.
//!
//! Linux shapes its RNG the same way: hardware entropy seeds a
//! stream cipher, and everything else (ISNs, XIDs, ASLR cookies)
//! draws from the cipher — never from rdtsc or a counter directly.
//!
//! Seed policy (per CVE-2024-35875's reasoning): RDRAND is the
//! preferred source under virtualization since the host can
//! influence nearly every other input. If RDRAND is absent we fall
//! back to rdtsc jitter — weak, and we say so loudly on the console.

use crate::pio::{irq_restore, irq_save};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static SEEDED: AtomicBool = AtomicBool::new(false);
static ISN_KEY0: AtomicU64 = AtomicU64::new(0);
static ISN_KEY1: AtomicU64 = AtomicU64::new(0);

/// Fast-key-erasure pool (`drivers/char/random.c` `crng_fast_key_erasure`):
/// each ChaCha20 block overwrites `state[4..12]` (the 256-bit key) with
/// bytes `0..32` and buffers only bytes `32..64`, zeroizing consumed
/// 8-byte words immediately so past draws (`SLAB_SECRET`, `AT_RANDOM`,
/// `getrandom`, `ISN_KEY`) are unrecoverable from live kernel memory.
struct Pool {
    state: [u32; 16],
    buf: [u8; 32],
    idx: usize,
}

static mut RNG: Pool = Pool {
    state: [0; 16],
    buf: [0; 32],
    idx: 32,
};

/// SAFETY: caller MUST hold `irq_save()` across the entire borrow.
unsafe fn rng_locked() -> &'static mut Pool {
    &mut *core::ptr::addr_of_mut!(RNG)
}

fn zeroize(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn rdrand64() -> Option<u64> {
    let mut v = 0u64;
    // Bounded retries; reject stuck all-0 / all-1 silicon faults (AMD
    // firmware RDRAND `0xffff_ffff_ffff_ffff` bug class).
    for _ in 0..16 {
        if unsafe { core::arch::x86_64::_rdrand64_step(&mut v) } == 1
            && v != 0
            && v != u64::MAX
        {
            return Some(v);
        }
    }
    None
}

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn block(out: &mut [u8; 64], st: &[u32; 16]) {
    let mut x = *st;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    for i in 0..16 {
        let w = x[i].wrapping_add(st[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

/// Ratchet `rng.state[4..12]` with the first 32 bytes of a fresh ChaCha20
/// block and stage the remaining 32 bytes in `rng.buf` (DJB / Linux
/// `crng_fast_key_erasure` backtracking resistance).
fn refill_fast_erasure(rng: &mut Pool) {
    let mut b = [0u8; 64];
    block(&mut b, &rng.state);
    for i in 0..8 {
        rng.state[4 + i] =
            u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    }
    rng.state[12] = 0;
    rng.state[13] = rng.state[13].wrapping_add(1);
    rng.buf.copy_from_slice(&b[32..64]);
    rng.idx = 0;
    zeroize(&mut b);
}

fn draw_u64_locked(rng: &mut Pool) -> u64 {
    if rng.idx >= 32 {
        refill_fast_erasure(rng);
    }
    let slot = &mut rng.buf[rng.idx..rng.idx + 8];
    let v = u64::from_le_bytes(slot.try_into().unwrap());
    zeroize(slot);
    rng.idx += 8;
    v
}

/// Seed the pool: 256 bits of RDRAND (mixed with RDTSC defense-in-depth)
/// when available, RDTSC jitter otherwise. Returns false when no working
/// RDRAND word succeeded.
pub fn init() -> bool {
    let have_cpuid = core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0;
    let mut have_hw = false;
    let mut seed = [0u8; 32];
    for (idx, c) in seed.chunks_exact_mut(8).enumerate() {
        let t = unsafe { core::arch::x86_64::_rdtsc() };
        let j = (t ^ (t >> 29)).wrapping_mul(0x9e37_79b9_7f4a_7c15 ^ (idx as u64));
        let v = if have_cpuid {
            match rdrand64() {
                Some(hw) => {
                    have_hw = true;
                    hw ^ j.rotate_left(17)
                }
                None => j,
            }
        } else {
            j
        };
        c.copy_from_slice(&v.to_le_bytes());
    }
    let f = irq_save();
    unsafe {
        let rng = rng_locked();
        rng.state[0] = 0x6170_7865;
        rng.state[1] = 0x3320_646e;
        rng.state[2] = 0x7962_2d32;
        rng.state[3] = 0x6b20_6574;
        for i in 0..8 {
            rng.state[4 + i] =
                u32::from_le_bytes(seed[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let t = core::arch::x86_64::_rdtsc();
        rng.state[12] = 0;
        rng.state[13] = 0;
        rng.state[14] = t as u32;
        rng.state[15] = (t >> 32) as u32;
        rng.idx = 32;
        refill_fast_erasure(rng);
        ISN_KEY0.store(draw_u64_locked(rng), Ordering::Relaxed);
        ISN_KEY1.store(draw_u64_locked(rng), Ordering::Relaxed);
    }
    zeroize(&mut seed);
    SEEDED.store(true, Ordering::Release);
    unsafe { irq_restore(f) };
    have_hw
}

/// Mix fresh hardware entropy (e.g. `virtio-rng`) into the pool with
/// IRQs masked, immediately ratchet via fast-key-erasure, and fold fresh
/// output into `ISN_KEY0`/`ISN_KEY1`.
pub fn reseed(entropy: &[u8]) {
    if !SEEDED.load(Ordering::Acquire) || entropy.is_empty() {
        return;
    }
    let f = irq_save();
    unsafe {
        let rng = rng_locked();
        for (i, &b) in entropy.iter().enumerate() {
            let w = 4 + (i / 4) % 8;
            rng.state[w] ^= (b as u32) << ((i % 4) * 8);
        }
        let t = core::arch::x86_64::_rdtsc();
        rng.state[14] ^= t as u32;
        rng.state[15] ^= (t >> 32) as u32;
        zeroize(&mut rng.buf);
        refill_fast_erasure(rng);
        ISN_KEY0.fetch_xor(draw_u64_locked(rng), Ordering::Relaxed);
        ISN_KEY1.fetch_xor(draw_u64_locked(rng), Ordering::Relaxed);
    }
    unsafe { irq_restore(f) };
}

/// Per-boot secret key for keyed-hash uses (TCP ISN, future cookies).
pub fn isn_key() -> (u64, u64) {
    (
        ISN_KEY0.load(Ordering::Relaxed),
        ISN_KEY1.load(Ordering::Relaxed),
    )
}

/// Next 64 bits of fast-key-erasure ChaCha20 output (IRQ-safe).
pub fn next_u64() -> u64 {
    assert!(
        SEEDED.load(Ordering::Acquire),
        "rand used before rand::init"
    );
    let f = irq_save();
    let v = unsafe { draw_u64_locked(rng_locked()) };
    unsafe { irq_restore(f) };
    v
}

/// RFC 7539 §2.3.2 ChaCha20 20-round block KAT + fast-key-erasure
/// post-draw zeroization & key-ratchet self-test.
pub fn selftest() -> bool {
    let st: [u32; 16] = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        0x0302_0100, 0x0706_0504, 0x0b0a_0908, 0x0f0e_0d0c,
        0x1312_1110, 0x1716_1514, 0x1b1a_1918, 0x1f1e_1d1c,
        0x0000_0001, 0x0900_0000, 0x4a00_0000, 0x0000_0000,
    ];
    let mut out = [0u8; 64];
    block(&mut out, &st);
    let w0 = u32::from_le_bytes(out[0..4].try_into().unwrap());
    let w1 = u32::from_le_bytes(out[4..8].try_into().unwrap());
    let w14 = u32::from_le_bytes(out[56..60].try_into().unwrap());
    let w15 = u32::from_le_bytes(out[60..64].try_into().unwrap());
    if w0 != 0xe4e7_f110 || w1 != 0x1559_3bd1 || w14 != 0xe883_d0cb || w15 != 0x4e3c_50a2 {
        return false;
    }
    let mut p = Pool { state: st, buf: [0; 32], idx: 32 };
    let a = draw_u64_locked(&mut p);
    // Key must have ratcheted away from `st[4..12]` and consumed slot `0..8` must be zeroed!
    if p.state[4..12] == st[4..12] || p.buf[0..8] != [0u8; 8] {
        return false;
    }
    let b = draw_u64_locked(&mut p);
    a != b && p.buf[8..16] == [0u8; 8]
}
