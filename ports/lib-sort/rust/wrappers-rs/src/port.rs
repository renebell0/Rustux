//! Port of sort_core.c — distilled lib/sort.c bottom-up heapsort.

/// upstream parent() — byte offset arithmetic, verbatim.
/// lsbit is upstream's `unsigned int` (32-bit) truncation of size & -size.
pub fn rb_parent_off(i: usize, lsbit: u32, size: usize) -> usize {
    let mut i = i;
    i -= size;
    i -= size & (0usize.wrapping_sub(i & lsbit as usize)) & usize::MAX;
    i / 2
}

pub fn swap_bytes_n(base: &mut [u8], a: usize, b: usize, n: usize) {
    for i in 0..n {
        base.swap(a + i, b + i);
    }
}

/// verbatim shape: __sort_r with counting cmp callback.
/// cmp takes byte offsets into base.
pub fn sort_core<F>(base: &mut [u8], num: usize, size: usize, cmp: &mut F, cmpcount: &mut u64)
where
    F: FnMut(&[u8], usize, usize) -> i32,
{
    let mut n = num * size;
    let mut a = (num / 2) * size;
    let lsbit = (size as u32) & (0u32.wrapping_sub(size as u32));
    let mut shift: usize = 0;

    if a == 0 {
        return;
    }

    macro_rules! do_cmp {
        ($x:expr, $y:expr) => {{
            *cmpcount += 1;
            cmp(base, $x, $y)
        }};
    }

    loop {
        let mut b: usize;
        let mut c: usize;
        let mut d: usize;

        if a != 0 {
            a -= size << shift;
        } else if n > 3 * size {
            n -= size;
            swap_bytes_n(base, 0, n, size);
            shift = if do_cmp!(size, 2 * size) <= 0 { 1 } else { 0 };
            a = size << shift;
            n -= size;
            swap_bytes_n(base, a, n, size);
        } else {
            break;
        }

        // sift element at "a" down — bottom-up variant
        b = a;
        loop {
            c = 2 * b + size;
            d = c + size;
            if d >= n {
                break;
            }
            b = if do_cmp!(c, d) > 0 { c } else { d };
        }
        if d == n {
            b = c;
        }

        // backtrack from "b" to correct location for "a"
        while b != a && do_cmp!(a, b) >= 0 {
            b = rb_parent_off(b, lsbit, size);
        }
        c = b; // where "a" belongs
        while b != a {
            b = rb_parent_off(b, lsbit, size);
            swap_bytes_n(base, b, c, size);
        }
    }

    n -= size;
    swap_bytes_n(base, 0, n, size);
    if n == size * 2 && do_cmp!(0, size) > 0 {
        swap_bytes_n(base, 0, size, size);
    }
}
