//! lib/argv_split.c port — in-place whitespace splitter.

fn isspace_c(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

pub fn count_argc(s: &[u8]) -> i32 {
    let mut count = 0;
    let mut was_space = true;
    for &c in s {
        if c == 0 {
            break;
        }
        if isspace_c(c) {
            was_space = true;
        } else if was_space {
            was_space = false;
            count += 1;
        }
    }
    count
}

/// Splits buf in place: overwrites whitespace with NULs, returns arg-start
/// offsets (capped at offs.len(); total count returned regardless).
pub fn argv_split_core(buf: &mut [u8], offs: &mut [i32]) -> i32 {
    let mut was_space = true;
    let mut na = 0i32;
    let mut i = 0usize;
    while i < buf.len() && buf[i] != 0 {
        if isspace_c(buf[i]) {
            was_space = true;
            buf[i] = 0;
        } else if was_space {
            was_space = false;
            if (na as usize) < offs.len() {
                offs[na as usize] = i as i32;
            }
            na += 1;
        }
        i += 1;
    }
    na
}
