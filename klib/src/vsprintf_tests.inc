// Tests for the real printf engine (`super`) and the `crate::fmt`
// compatibility layer over it.
//
// The engine tests mirror the C selftest expectations (hand-derived,
// checked against the C code, not copied from C output); they are the
// same vectors as `ports/lib-vsprintf/rust/wrappers-rs/src/port.rs`
// `mod tests`, minus `harness_determinism` (the differential harness
// lives only in the port crate).

use super::*;
use std::string::String;

fn fmt_to_string(fmt: &[u8], args: &[Arg], env: &Env) -> (String, i32) {
    let mut buf = [0u8; 512];
    let (r, n) = {
        let mut out = Out::new(&mut buf, 512);
        let r = vsnprintf(&mut out, fmt, args, env);
        (r, out.pos.min(512))
    };
    let s = String::from_utf8_lossy(&buf[..n]).into_owned();
    (s, r)
}

fn env_with_str(s: &str) -> Env {
    let mut e = Env::new();
    e.strpool[..s.len()].copy_from_slice(s.as_bytes());
    e
}

/// `crate::fmt::vsnprintf` into a fresh buffer; returns (string, ret).
fn compat(fmt: &[u8], args: &[crate::fmt::Arg]) -> (String, i64) {
    let mut buf = [0u8; 256];
    let r = crate::fmt::vsnprintf(&mut buf, fmt, args);
    let n = (r as usize).min(255);
    let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
    (
        String::from_utf8_lossy(&buf[..end]).into_owned(),
        r,
    )
}

#[test]
fn ints_and_flags() {
    let e = Env::new();
    assert_eq!(fmt_to_string(b"%d", &[Arg::I(-42)], &e).0, "-42");
    assert_eq!(
        fmt_to_string(b"%5d|%-8x|%c", &[Arg::I(42), Arg::I(255), Arg::C(65)], &e).0,
        "   42|ff      |A"
    );
    assert_eq!(fmt_to_string(b"%08lx", &[Arg::U(0xabc)], &e).0, "00000abc");
    assert_eq!(
        fmt_to_string(b"%#x %#o", &[Arg::I(255), Arg::I(8)], &e).0,
        "0xff 010"
    );
    // width -3 -> LEFT, width 3; precision -1 -> 0 (nonzero still prints).
    assert_eq!(
        fmt_to_string(b"%*.*d", &[Arg::I(-3), Arg::I(-1), Arg::I(42)], &e).0,
        "42 "
    );
    // width clamps to FIELD_WIDTH_MAX 8388607; the 512-byte test buffer truncates the string.
    let (s, r) = fmt_to_string(b"%10000000d", &[Arg::I(7)], &e);
    assert_eq!(r, 8388607);
    assert_eq!(s.len(), 512);
}

#[test]
fn strings_and_precision() {
    let e = env_with_str("hello world");
    assert_eq!(
        fmt_to_string(b"s=%s n=%x", &[Arg::S(0), Arg::I(255)], &e).0,
        "s=hello world n=ff"
    );
    assert_eq!(
        fmt_to_string(b"%.3s:%.*s", &[Arg::S(0), Arg::I(2), Arg::S(0)], &e).0,
        "hel:he"
    );
    assert_eq!(
        fmt_to_string(b"%.40000s", &[Arg::S(0)], &e).0,
        "hello world"
    );
    assert_eq!(fmt_to_string(b"[%s]", &[Arg::SNull], &e).0, "[(null)]");
    assert_eq!(fmt_to_string(b"[%s]", &[Arg::SBad], &e).0, "[(efault)]");
}

#[test]
fn invalid_conversions_stop() {
    let e = Env::new();
    assert_eq!(fmt_to_string(b"ab%ncd%d", &[Arg::I(1)], &e).0, "ab");
    assert_eq!(fmt_to_string(b"ab%fcd%d", &[Arg::I(1)], &e).0, "ab");
    assert_eq!(fmt_to_string(b"abc%", &[], &e).0, "abc");
    assert_eq!(fmt_to_string(b"ab%qcd%d", &[Arg::I(1)], &e).0, "ab");
}

#[test]
fn pointer_hash_and_err() {
    let e = Env::new();
    assert_eq!(
        fmt_to_string(b"p=%p", &[Arg::P(0)], &e).0,
        "p=0000000000000000"
    );
    assert_eq!(
        fmt_to_string(b"%pe", &[Arg::P(0u64.wrapping_sub(22))], &e).0,
        "-EINVAL"
    );
    assert_eq!(
        fmt_to_string(b"%pe", &[Arg::P(0u64.wrapping_sub(2))], &e).0,
        "-ENOENT"
    );
    // %pe of a non-ERR_PTR is plain %p: hashed, 000000003c085115.
    assert_eq!(
        fmt_to_string(b"%pe", &[Arg::P(0x1234)], &e).0,
        "000000003c085115"
    );
}

#[test]
fn uuid_and_hex() {
    let mut e = Env::new();
    for i in 0..16 {
        e.data[i] = i as u8;
    }
    assert_eq!(
        fmt_to_string(b"%pUl", &[Arg::Pool(0)], &e).0,
        "03020100-0504-0706-0809-0a0b0c0d0e0f"
    );
    assert_eq!(
        fmt_to_string(b"%pUb", &[Arg::Pool(0)], &e).0,
        "00010203-0405-0607-0809-0a0b0c0d0e0f"
    );
    e.data[0] = 0xde;
    e.data[1] = 0xad;
    e.data[2] = 0xbe;
    e.data[3] = 0xef;
    assert_eq!(fmt_to_string(b"%4ph", &[Arg::Pool(0)], &e).0, "de ad be ef");
    assert_eq!(fmt_to_string(b"%4phN", &[Arg::Pool(0)], &e).0, "deadbeef");
}

#[test]
fn bitmaps() {
    let mut e = Env::new();
    e.data[0] = 0x23;
    assert_eq!(fmt_to_string(b"%8pb", &[Arg::Pool(0)], &e).0, "23");
    assert_eq!(fmt_to_string(b"%8pbl", &[Arg::Pool(0)], &e).0, "0-1,5");
    assert_eq!(fmt_to_string(b"%pb", &[Arg::Pool(0)], &e).0, "");
}

/// Like `fmt_to_string` but keeps raw bytes: `%pE` can pass Latin-1 bytes
/// through unescaped, which is not valid UTF-8.
fn fmt_to_bytes(fmt: &[u8], args: &[Arg], env: &Env) -> (std::vec::Vec<u8>, i32) {
    let mut buf = [0u8; 512];
    let r = {
        let mut out = Out::new(&mut buf, 512);
        vsnprintf(&mut out, fmt, args, env)
    };
    let n = (r as usize).min(512);
    (buf[..n].to_vec(), r)
}

#[test]
fn dentry_names_are_live_strpool_reads() {
    // Regression: the C keeps dentry/fwnode names as live pointers into
    // strpool, so a later `lay_str` overwriting the region changes the
    // name. Snapshot copies diverged (seed -1, op 56: leaf "kvVBBRi"
    // became "Mkcxv" in the C).
    let mut e = Env::new();
    e.strpool[100..107].copy_from_slice(b"abcdef\0");
    e.dentry_offs = [100, SPSZ, SPSZ, SPSZ];
    let (s, r) = fmt_to_string(b"%pd", &[Arg::Dentry], &e);
    assert_eq!(r, 6);
    assert_eq!(s, "abcdef");
    e.strpool[100..103].copy_from_slice(b"XY\0");
    let (s, r) = fmt_to_string(b"%pd", &[Arg::Dentry], &e);
    assert_eq!(r, 2);
    assert_eq!(s, "XY");
    e.strpool[200..205].copy_from_slice(b"node\0");
    e.fwnode_name_offs = [200, SPSZ, SPSZ];
    let (s, r) = fmt_to_string(b"%pfwP", &[Arg::Fwnode], &e);
    assert_eq!(r, 4);
    assert_eq!(s, "node");
}

#[test]
fn pE_escape_uses_kernel_ctype() {
    // Regression: the port's ASCII-only `isprint` octal-escaped Latin-1
    // bytes the kernel passes through raw (kernel `_ctype` marks 160-255
    // printable, 128-159 not). Vectors verified against the C harness
    // (seq op 88, seed 100): data = EC 8D 6A C7 14 FE 56 A7.
    let mut e = Env::new();
    e.data[..8].copy_from_slice(&[0xec, 0x8d, 0x6a, 0xc7, 0x14, 0xfe, 0x56, 0xa7]);
    // %pE with no flag letters -> ESCAPE_ANY_NP: EC raw, 8D octal, 'j'
    // raw, C7 raw, 14 octal, FE raw, 'V' raw, A7 raw.
    let (out, r) = fmt_to_bytes(b"%*pE", &[Arg::I(8), Arg::Pool(0)], &e);
    assert_eq!(r, 14);
    assert_eq!(
        out,
        [0xec, b'\\', b'2', b'1', b'5', b'j', 0xc7, b'\\', b'0', b'2', b'4', 0xfe, b'V', 0xa7]
    );
    // %pEa -> ESCAPE_ANY: every byte octal-escaped, incl. printable 'j'.
    let (out, r) = fmt_to_bytes(b"%*pEa", &[Arg::I(4), Arg::Pool(0)], &e);
    assert_eq!(r, 16);
    assert_eq!(
        out,
        b"\\354\\215\\152\\307".to_vec()
    );
    // %pEch -> ESCAPE_SPECIAL | ESCAPE_HEX: every byte \x.. escaped.
    let (out, r) = fmt_to_bytes(b"%*pEch", &[Arg::I(3), Arg::Pool(0)], &e);
    assert_eq!(r, 12);
    assert_eq!(out, b"\\xec\\x8d\\x6a".to_vec());
}

#[test]
fn strtox() {
    let s = b"0xdeadBEEF\0\0\0\0";
    let (v, e) = simple_strtoull(s, 0);
    assert_eq!((v, e), (0xdeadbeef, 10));
    let (v, e) = simple_strtoull(b"777\0\0\0\0", 0);
    assert_eq!((v, e), (777, 3));
    // base 0, "0777" has a leading 0 -> base 8.
    let (v, e) = simple_strtoull(b"0777\0\0\0\0", 0);
    assert_eq!((v, e), (511, 4));
    let (v, e) = simple_strtoull(b"99999999999999999999999999\0\0\0\0", 10);
    assert_eq!(v, u64::MAX);
    assert!(e > 0);
    let (v, e) = simple_strtol(b"-42\0\0\0\0", 10);
    assert_eq!((v, e), (-42, 3));
}

#[test]
fn isatap_dotted_quad_tail() {
    // CVE-2026-31630 shape: an ISATAP address takes the dotted-quad tail
    // in `ip6_compressed_string`, so `%pISpc` of it is 50 chars (+ NUL =
    // 51) — one more than the 50-byte buffer the RxRPC caller sized for.
    // The corpus never hits this (sa6_addr is random bytes); this test
    // pins the shape by hand against the C (`useIPv4 = v4mapped ||
    // isatap`, range 6, dotted-quad tail). The Rustux path is safe by
    // construction: the sockaddr scratch is `SBuf<64>` and every consumer
    // writes through the bounded `Out`.
    let mut e = Env::new();
    let addr: [u8; 16] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x5e, 0xfe, 0xff, 0xff,
        0xff, 0xff,
    ];
    e.data[..16].copy_from_slice(&addr);
    assert_eq!(
        fmt_to_string(b"%pI6c", &[Arg::Pool(0)], &e).0,
        "ffff:ffff:ffff:ffff:0:5efe:255.255.255.255"
    );
    e.sa_family = 10;
    e.sa6_addr = addr;
    e.sa6_port = 65535; // 0xffff: swap-invariant, dodges byte-order in the test
    let (s, r) = fmt_to_string(b"%pISpc", &[Arg::Sock], &e);
    assert_eq!(s, "[ffff:ffff:ffff:ffff:0:5efe:255.255.255.255]:65535");
    assert_eq!(s.len(), 50);
    assert_eq!(r, 50);
}

#[test]
fn compat_basic_and_truncation() {
    use crate::fmt::Arg as FArg;
    assert_eq!(compat(b"%d", &[FArg::I(-42)]).0, "-42");
    assert_eq!(
        compat(b"%5d|%-8x|%c", &[FArg::I(42), FArg::I(255), FArg::C(65)]).0,
        "   42|ff      |A"
    );
    assert_eq!(
        compat(b"%s=%d%%", &[FArg::S(b"boot"), FArg::I(33)]).0,
        "boot=33%"
    );
    // would-be length + NUL termination on a small buffer.
    let mut buf = [0u8; 5];
    let r = crate::fmt::vsnprintf(&mut buf, b"hello world", &[]);
    assert_eq!(r, 11);
    assert_eq!(&buf, b"hell\0");
    // empty destination: would-be length, nothing written.
    let mut empty: [u8; 0] = [];
    assert_eq!(crate::fmt::vsnprintf(&mut empty, b"abc", &[]), 3);
    // fmt stops at the first NUL.
    assert_eq!(compat(b"ab\0%d", &[FArg::I(1)]).0, "ab");
}

#[test]
fn compat_ptr_hash() {
    use crate::fmt::Arg as FArg;
    // %p is the SipHash, 16 hex digits, no 0x prefix (kernel semantics).
    assert_eq!(compat(b"%p", &[FArg::P(0x1234)]).0, "000000003c085115");
    assert_eq!(compat(b"%p", &[FArg::P(0)]).0, "0000000000000000");
}

#[test]
fn compat_unknown_stops_and_neg_precision() {
    use crate::fmt::Arg as FArg;
    assert_eq!(compat(b"ab%ncd%d", &[FArg::I(1)]).0, "ab");
    assert_eq!(compat(b"ab%fcd", &[]).0, "ab");
    // negative * precision clamps to 0 (kernel); negative * width -> LEFT.
    assert_eq!(
        compat(b"%*.*d", &[FArg::I(-3), FArg::I(-1), FArg::I(42)]).0,
        "42 "
    );
}

#[test]
fn compat_strpool() {
    use crate::fmt::Arg as FArg;
    // several %s args share the pool; empty and NUL-containing strings.
    assert_eq!(
        compat(b"%s|%s|%s", &[FArg::S(b"a"), FArg::S(b""), FArg::S(b"bc")]).0,
        "a||bc"
    );
    assert_eq!(compat(b"[%s]", &[FArg::S(b"ab\0cd")]).0, "[ab]");
    // the seq_buf hexdump shape: prefix + hashed pointer + line.
    let (s, _) = compat(
        b"%s%p: %s\n",
        &[FArg::S(b""), FArg::P(0x1234), FArg::S(b"de ad")],
    );
    assert_eq!(s, "000000003c085115: de ad\n");
}

#[test]
fn engine_vscnprintf_and_vsprintf() {
    let e = Env::new();
    let mut buf = [0u8; 8];
    let mut out = Out::new(&mut buf, 8);
    // vscnprintf returns chars actually written (size 0 -> 0).
    assert_eq!(vscnprintf(&mut out, b"hello world", &[], &e), 7);
    assert_eq!(&buf[..7], b"hello w");
    let mut buf2 = [0u8; 16];
    let mut out2 = Out::new(&mut buf2, 16);
    assert_eq!(vsprintf(&mut out2, b"%d", &[Arg::I(42)], &e), 2);
    assert_eq!(&buf2[..2], b"42");
}
