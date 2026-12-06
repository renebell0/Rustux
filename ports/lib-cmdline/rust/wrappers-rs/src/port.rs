//! Port of lib/cmdline.c: get_option/get_range/get_options, memparse,
//! parse_option_str, next_arg — plus the simple_strtoull chain from
//! lib/vsprintf.c it depends on. Strings are &mut [u8] byte slices; all
//! pointer positions become indices into a NUL-terminated region.

pub fn k_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}
fn isdigit(c: u8) -> bool {
    c.is_ascii_digit()
}
fn isxdigit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}
fn tolower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c + 32
    } else {
        c
    }
}

fn skip_spaces(s: &[u8], i: usize) -> usize {
    let mut i = i;
    while s[i] != 0 && k_isspace(s[i]) {
        i += 1;
    }
    i
}

fn byte_at(s: &[u8], i: usize) -> u8 {
    if i < s.len() {
        s[i]
    } else {
        0
    }
}

/// _parse_integer_fixup_radix: returns (new_pos, base)
fn fixup_radix(s: &[u8], i: usize, base: &mut u32) -> usize {
    if *base == 0 {
        if s[i] == b'0' {
            if tolower(byte_at(s, i + 1)) == b'x' && isxdigit(byte_at(s, i + 2)) {
                *base = 16;
            } else {
                *base = 8;
            }
        } else {
            *base = 10;
        }
    }
    if *base == 16 && s[i] == b'0' && tolower(byte_at(s, i + 1)) == b'x' {
        i + 2
    } else {
        i
    }
}

const KSTRTOX_OVERFLOW: u32 = 1 << 31;

/// _parse_integer_limit: returns chars-consumed | overflow bit
fn parse_integer_limit(
    s: &[u8],
    i: usize,
    base: u32,
    max_chars: usize,
    init: u64,
    out: &mut u64,
) -> u32 {
    let mut res = init;
    let mut overflow = 0u32;
    let mut rv = 0usize;
    while rv < max_chars {
        let c = byte_at(s, i + rv);
        let lc = tolower(c);
        let val = if isdigit(c) {
            (c - b'0') as u32
        } else if (b'a'..=b'f').contains(&lc) {
            (lc - b'a' + 10) as u32
        } else {
            break;
        };
        if val >= base {
            break;
        }
        if res & (!0u64 << 60) != 0 {
            let (m, mo) = res.overflowing_mul(base as u64);
            let (a, ao) = m.overflowing_add(val as u64);
            res = a;
            if mo || ao {
                res = u64::MAX;
                overflow = KSTRTOX_OVERFLOW;
            }
        } else {
            res = res * base as u64 + val as u64;
        }
        rv += 1;
    }
    *out = res;
    (rv as u32) | overflow
}

/// simple_strntoull: returns (value, endpos)
pub fn simple_strntoull(s: &[u8], startp: usize, base_in: u32, max_chars: usize) -> (u64, usize) {
    let mut base = base_in;
    let mut cp = fixup_radix(s, startp, &mut base);
    let prefix_chars = cp - startp;
    if prefix_chars < max_chars {
        let mut result = 0u64;
        let rv = parse_integer_limit(s, cp, base, max_chars - prefix_chars, 0, &mut result);
        cp += (rv & !KSTRTOX_OVERFLOW) as usize;
        (result, cp)
    } else {
        (0, startp + max_chars)
    }
}

pub fn simple_strtoull(s: &[u8], cp: usize, base: u32) -> (u64, usize) {
    simple_strntoull(s, cp, base, usize::MAX)
}

fn simple_strtol(s: &[u8], cp: usize, base: u32) -> (i64, usize) {
    if byte_at(s, cp) == b'-' {
        let (v, e) = simple_strtoull(s, cp + 1, base);
        (-(v as i64), e)
    } else {
        let (v, e) = simple_strtoull(s, cp, base);
        (v as i64, e)
    }
}

/// get_range: str is positioned at the '-'. Writes up to n ints into
/// `pint` starting at pi, returns inc_counter.
fn get_range(s: &[u8], str_pos: &mut usize, ints: &mut [i32], pi: &mut usize, n: i32) -> i32 {
    *str_pos += 1;
    let (upper64, _) = simple_strtol(s, *str_pos, 0);
    let upper_range = upper64 as i32;
    let pint = ints[*pi]; // get_option just wrote the lower bound here
    let r = (upper_range as i64) - (pint as i64);
    let mut inc = r as i32;
    if r != inc as i64 {
        inc = if upper_range < pint { -1 } else { i32::MAX };
    }
    let mut x = pint;
    let mut nn = n;
    while nn > 0 && x < upper_range {
        ints[*pi] = x;
        *pi += 1;
        x = x.wrapping_add(1);
        nn -= 1;
    }
    inc
}

/// get_option: returns (result_code, value, new_str_pos)
/// str_pos points at the current parse position in s.
pub fn get_option(s: &[u8], str_pos: &mut usize, pint: Option<&mut i32>) -> i32 {
    let cur = *str_pos;
    if s[cur] == 0 {
        return 0;
    }
    let (value, start);
    if s[cur] == b'-' {
        start = cur + 1;
        let (v, e) = simple_strtoull(s, start, 0);
        value = (v as i64).wrapping_neg() as i32;
        *str_pos = e;
    } else {
        start = cur;
        let (v, e) = simple_strtoull(s, start, 0);
        value = v as i32;
        *str_pos = e;
    }
    if let Some(p) = pint {
        *p = value;
    }
    if start == *str_pos {
        return 0;
    }
    if byte_at(s, *str_pos) == b',' {
        *str_pos += 1;
        return 2;
    }
    if byte_at(s, *str_pos) == b'-' {
        return 3;
    }
    1
}

/// get_options: returns (endpos); ints[0] = count collected.
pub fn get_options(s: &[u8], mut str_pos: usize, nints: i32, ints: &mut [i32]) -> usize {
    let validate = nints == 0;
    let mut i: i64 = 1;
    while i < nints as i64 || validate {
        let pi = if validate { 0usize } else { i as usize };
        let res = get_option(s, &mut str_pos, Some(&mut ints[pi]));
        if res == 0 {
            break;
        }
        if res == 3 {
            let n = if validate { 0 } else { nints - i as i32 };
            let mut wpi = pi;
            let range_nums = get_range(s, &mut str_pos, ints, &mut wpi, n);
            if range_nums < 0 {
                break;
            }
            if !validate && range_nums > n {
                i = nints as i64;
                break;
            }
            if range_nums >= i32::MAX - i as i32 {
                break;
            }
            i += (range_nums - 1) as i64;
        }
        i += 1;
        if res == 1 {
            break;
        }
    }
    ints[0] = (i - 1) as i32;
    str_pos
}

/// memparse: returns (value, endpos)
pub fn memparse(s: &[u8], ptr: usize) -> (u64, usize) {
    let (mut ret, mut endptr) = simple_strtoull(s, ptr, 0);
    let mut shl: u32 = 0;
    // upstream's switch is pure fallthrough: E=60, P=50, T=40, G=30, M=20, K=10
    match byte_at(s, endptr) {
        b'E' | b'e' => shl = 60,
        b'P' | b'p' => shl = 50,
        b'T' | b't' => shl = 40,
        b'G' | b'g' => shl = 30,
        b'M' | b'm' => shl = 20,
        b'K' | b'k' => shl = 10,
        _ => {}
    }
    if shl != 0 && ptr != endptr {
        if shl >= 64 || (ret >> (64 - shl)) != 0 {
            ret = u64::MAX;
        } else {
            ret <<= shl;
        }
        endptr += 1;
    }
    (ret, endptr)
}

pub fn parse_option_str(s: &[u8], mut i: usize, option: &[u8]) -> bool {
    while s[i] != 0 {
        let olen = option.len();
        if i + olen <= s.len() && &s[i..i + olen] == option {
            i += olen;
            let c = byte_at(s, i);
            if c == 0 || c == b',' {
                return true;
            }
        }
        while s[i] != 0 && s[i] != b',' {
            i += 1;
        }
        if s[i] == b',' {
            i += 1;
        }
    }
    false
}

/// next_arg over an in-place buffer at offset `off`. Returns
/// (rest_pos, param_pos, val_pos_or_NONE). Mutates s in place.
pub fn next_arg(s: &mut [u8], mut off: usize) -> (usize, usize, Option<usize>) {
    let mut in_quote = 0i32;
    let mut quoted = 0i32;
    if s[off] == b'"' {
        off += 1;
        in_quote = 1;
        quoted = 1;
    }
    let mut equals = 0usize;
    let mut i = 0usize;
    while s[off + i] != 0 {
        if k_isspace(s[off + i]) && in_quote == 0 {
            break;
        }
        if equals == 0 && s[off + i] == b'=' {
            equals = i;
        }
        if s[off + i] == b'"' {
            in_quote = 1 - in_quote;
        }
        i += 1;
    }
    let param = off;
    let mut val = None;
    if equals != 0 {
        s[off + equals] = 0;
        let mut v = off + equals + 1;
        if s[v] == b'"' {
            v += 1;
            if s[off + i - 1] == b'"' {
                s[off + i - 1] = 0;
            }
        }
        val = Some(v);
    }
    if quoted != 0 && i > 0 && s[off + i - 1] == b'"' {
        s[off + i - 1] = 0;
    }
    let rest = if s[off + i] != 0 {
        s[off + i] = 0;
        off + i + 1
    } else {
        off + i
    };
    (skip_spaces(s, rest), param, val)
}
