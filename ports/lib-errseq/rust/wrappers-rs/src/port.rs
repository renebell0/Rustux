//! lib/errseq.c port — error-sequence counter.
//! cmpxchg collapses to a direct store (single-threaded harness).

pub type ErrseqT = u32;
pub const MAX_ERRNO: u32 = 4095;
pub const ERRSEQ_SHIFT: u32 = 12;
pub const ERRSEQ_SEEN: u32 = 1 << ERRSEQ_SHIFT;
pub const ERRNO_MASK: u32 = ERRSEQ_SEEN - 1;
pub const ERRSEQ_CTR_INC: u32 = 1 << (ERRSEQ_SHIFT + 1);

/// Returns cur (post-store value) and whether the WARN path fired.
pub fn errseq_set(eseq: &mut ErrseqT, err: i32) -> (ErrseqT, bool) {
    let mut old = *eseq;
    if err == 0 || (-err as u32) > MAX_ERRNO {
        return (old, true);
    }
    // upstream `for(;;)` retries only on a lost cmpxchg race; unreachable here
    let mut new = (old & !(ERRNO_MASK | ERRSEQ_SEEN)) | (-err) as u32;
    if old & ERRSEQ_SEEN != 0 {
        new = new.wrapping_add(ERRSEQ_CTR_INC);
    }
    if new != old {
        *eseq = new;
    }
    let _ = &mut old;
    (new, false)
}

pub fn errseq_sample(eseq: &ErrseqT) -> ErrseqT {
    let mut old = *eseq;
    if old & ERRSEQ_SEEN == 0 {
        old = 0;
    }
    old
}

pub fn errseq_check(eseq: &ErrseqT, since: ErrseqT) -> i32 {
    let cur = *eseq;
    if cur == since {
        return 0;
    }
    -((cur & ERRNO_MASK) as i32)
}

pub fn errseq_check_and_advance(eseq: &mut ErrseqT, since: &mut ErrseqT) -> i32 {
    let mut err = 0;
    let old = *eseq;
    // upstream `while` iterates only on a lost cmpxchg race; impossible here
    if old != *since {
        let new = old | ERRSEQ_SEEN;
        if new != old {
            *eseq = new; // collapsed cmpxchg
        }
        *since = new;
        err = -((new & ERRNO_MASK) as i32);
    }
    err
}
