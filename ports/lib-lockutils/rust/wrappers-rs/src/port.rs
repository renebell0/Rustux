//! lib/dec_and_lock.c + lib/bucket_locks.c, single-threaded model.

pub const ENOMEM: i32 = 12;

pub fn atomic_add_unless(a: &mut i32, v: i32, u: i32) -> bool {
    if *a != u {
        *a = a.wrapping_add(v);
        true
    } else {
        false
    }
}
fn atomic_dec_and_test(a: &mut i32) -> bool {
    *a = a.wrapping_sub(1);
    *a == 0
}

pub fn atomic_dec_and_lock(a: &mut i32, lock: &mut u8) -> i32 {
    if atomic_add_unless(a, -1, 1) {
        return 0;
    }
    *lock = 1;
    if atomic_dec_and_test(a) {
        return 1;
    }
    *lock = 0;
    0
}

pub fn atomic_dec_and_lock_irqsave(a: &mut i32, lock: &mut u8, flags: &mut u64) -> i32 {
    if atomic_add_unless(a, -1, 1) {
        return 0;
    }
    *flags = 0x246;
    *lock = 1;
    if atomic_dec_and_test(a) {
        return 1;
    }
    *lock = 0;
    0
}
pub fn atomic_dec_and_raw_lock(a: &mut i32, lock: &mut u8) -> i32 {
    atomic_dec_and_lock(a, lock)
}
pub fn atomic_dec_and_raw_lock_irqsave(a: &mut i32, lock: &mut u8, flags: &mut u64) -> i32 {
    atomic_dec_and_lock_irqsave(a, lock, flags)
}

/// __alloc_bucket_spinlocks sizing: returns Err(ENOMEM) on injected
/// failure, else Ok(mask). `nr_pcpus` = num_possible_cpus model.
pub fn alloc_bucket_spinlocks(
    nr_pcpus: u32,
    max_size: usize,
    cpu_mult: u32,
    alloc_fails: bool,
    locks: &mut [u8],
) -> Result<u32, i32> {
    let size = if cpu_mult != 0 {
        let n = nr_pcpus.min(64);
        ((n as usize) * (cpu_mult as usize)).min(max_size)
    } else {
        max_size
    };
    if alloc_fails {
        return Err(-ENOMEM);
    }
    for l in locks.iter_mut().take(size) {
        *l = 0; // spin_lock_init
    }
    Ok(size as u32 - 1)
}
