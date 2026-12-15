use super::*;
use crate::fmt::{bstr_printf, vbin_printf, Arg};

#[test]
fn init_and_empty() {
    let mut backing = [0u8; 16];
    let s = SeqBuf::new(&mut backing);
    assert_eq!(s.size(), 16);
    assert_eq!(s.len(), 0);
    assert_eq!(s.used(), 0);
    assert_eq!(s.buffer_left(), 16);
    assert!(!s.has_overflowed());
}

#[test]
fn putc_puts() {
    let mut backing = [0u8; 16];
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.putc(b'a'), 0);
    assert_eq!(s.puts(b"bc\0ignored"), 0);
    assert_eq!(s.len(), 3);
    // puts wrote the NUL but doesn't count it
    assert_eq!(s.as_slice(), b"abc");
    assert_eq!(s.buffer_left(), 13);
}

#[test]
fn exact_fit_then_overflow() {
    let mut backing = [0u8; 4];
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.putmem(b"abcd"), 0);
    assert_eq!(s.used(), 4);
    assert_eq!(s.putc(b'x'), -1); // no room
    assert!(s.has_overflowed());
    assert_eq!(s.buffer_left(), 0);
    assert_eq!(s.used(), 4); // used clamps at size
}

#[test]
fn puts_overflow_strscpy() {
    let mut backing = [0u8; 4];
    let mut s = SeqBuf::new(&mut backing);
    // "hello" + NUL = 6 > 4: strscpy writes "hel\0" then overflow
    assert_eq!(s.puts(b"hello"), -1);
    assert!(s.has_overflowed());
    assert_eq!(s.as_slice(), b"hel\0");
}

#[test]
fn putmem_partial() {
    let mut backing = [0u8; 6];
    let mut s = SeqBuf::new(&mut backing);
    s.putmem(b"ab");
    assert_eq!(s.putmem(b"cdefgh"), -1); // 6 > 4 left: writes "cdef"
    assert_eq!(s.as_slice(), b"abcdef");
    assert!(s.has_overflowed());
}

#[test]
fn get_buf_commit() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    let (off, n) = s.get_buf().unwrap();
    assert_eq!((off, n), (0, 8));
    s.tail_mut().unwrap()[..3].copy_from_slice(b"xyz");
    s.commit(3);
    assert_eq!(s.as_slice(), b"xyz");
    s.commit(-1); // error signal -> overflow
    assert!(s.has_overflowed());
    assert!(s.get_buf().is_none());
}

#[test]
#[should_panic]
fn commit_past_end_panics() {
    // C BUG_ON(len + num > size) — same contract violation
    let mut backing = [0u8; 4];
    let mut s = SeqBuf::new(&mut backing);
    s.commit(5);
}

#[test]
fn pop() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.pop(), -1); // empty
    s.putmem(&[b'a', 0x80]);
    // upstream (unsigned int)(char) sign-extends: 0x80 -> -128
    assert_eq!(s.pop(), -128);
    assert_eq!(s.pop(), b'a' as i64);
    assert_eq!(s.pop(), -1);
}

#[test]
fn terminate_str_strlen() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    s.puts(b"hi\0");
    assert_eq!(s.strlen(), 2);
    assert_eq!(s.str(), b"hi\0");
    // full buffer: NUL steals the last byte
    let mut b2 = [0u8; 4];
    let mut s2 = SeqBuf::new(&mut b2);
    s2.putmem(b"abcd");
    assert_eq!(s2.strlen(), 3);
    assert_eq!(s2.str(), b"abc\0");
    assert_eq!(s2.used(), 4); // the lost byte still counts as used
}

#[test]
fn init_append() {
    let mut backing = *b"old\0xxxxx";
    let mut s = SeqBuf::init_append(&mut backing[..], 9);
    assert_eq!(s.len(), 3); // strnlen "old"
    s.puts(b"!\0");
    assert_eq!(s.str(), b"old!\0");
    // no NUL within size -> overflow
    let mut b2 = *b"full";
    let s2 = SeqBuf::init_append(&mut b2[..], 4);
    assert!(s2.has_overflowed());
}

#[test]
fn set_overflow_clears_tail() {
    let mut backing = [0xffu8; 8];
    let mut s = SeqBuf::new(&mut backing);
    s.putmem(b"ab");
    s.set_overflow();
    assert!(s.has_overflowed());
    // bytes len..size zeroed
    assert_eq!(&s.buf()[2..8], &[0; 6]);
}

#[test]
fn clear_resets() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    s.putmem(b"abcd");
    s.set_overflow();
    s.clear();
    assert_eq!(s.len(), 0);
    assert!(!s.has_overflowed());
    assert_eq!(s.buf()[0], 0);
}

#[test]
fn putmem_hex() {
    let mut backing = [0u8; 64];
    let mut s = SeqBuf::new(&mut backing);
    // little-endian: bytes reversed per chunk
    assert_eq!(s.putmem_hex(&[0x01, 0x02, 0x03]), 0);
    assert_eq!(s.as_slice(), b"030201 ");
}

#[test]
fn vprintf_printf() {
    let mut backing = [0u8; 64];
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.printf(b"%s=%d\n", &[Arg::S(b"x"), Arg::I(-42)]), 0);
    assert_eq!(s.as_slice(), b"x=-42\n");
    // overflow: result doesn't fit -> overflow set
    let mut b2 = [0u8; 5];
    let mut s2 = SeqBuf::new(&mut b2);
    assert_eq!(s2.printf(b"%s", &[Arg::S(b"toolong")]), -1);
    assert!(s2.has_overflowed());
}

#[test]
fn to_user() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    s.putmem(b"abcdef");
    let mut dst = [0u8; 8];
    assert_eq!(s.to_user(&mut dst, 0, 0), 0); // cnt==0
    assert_eq!(s.to_user(&mut dst, 0, 3), 3);
    assert_eq!(&dst[..3], b"abc");
    assert_eq!(s.to_user(&mut dst, 2, 10), 4); // clamped to used-start
    assert_eq!(&dst[..4], b"cdef");
    assert_eq!(s.to_user(&mut dst, 6, 4), -16); // -EBUSY past used
    let mut empty = [0u8; 0];
    assert_eq!(s.to_user(&mut empty, 0, 2), -14); // -EFAULT nothing copied
    // short dst: partial copy counted
    let mut tiny = [0u8; 2];
    assert_eq!(s.to_user(&mut tiny, 0, 6), 2);
}

#[test]
fn hex_dump_to_buffer_groups() {
    let mut lb = [0u8; 131];
    let data = [0x11u8, 0x22, 0x33, 0x44];
    // groupsize 1: "11 22 33 44"
    let n = hex_dump_to_buffer(&data, 4, 16, 1, &mut lb, false);
    assert_eq!(&lb[..n as usize], b"11 22 33 44");
    // groupsize 2 (LE): u16 LE loads -> "2211 4433"
    let mut lb2 = [0u8; 131];
    let n = hex_dump_to_buffer(&data, 4, 16, 2, &mut lb2, false);
    assert_eq!(&lb2[..n as usize], b"2211 4433");
    // groupsize 4 (LE): "44332211"
    let mut lb3 = [0u8; 131];
    let n = hex_dump_to_buffer(&data, 4, 16, 4, &mut lb3, false);
    assert_eq!(&lb3[..n as usize], b"44332211");
}

#[test]
fn hex_dump_to_buffer_ascii() {
    let mut lb = [0u8; 131];
    let data = [0x41u8, 0x42, 0x01];
    let n = hex_dump_to_buffer(&data, 3, 16, 1, &mut lb, true);
    let line = &lb[..n as usize];
    assert!(line.starts_with(b"41 42 01 "));
    assert!(line.ends_with(b"AB."));
    // ascii_column = 16*2 + 16/1 + 1 = 49, + 3 ascii chars
    assert_eq!(line.len(), 49 + 3);
}

#[test]
fn hex_dump_to_buffer_linebuf_too_small() {
    let data = [0x11u8; 16];
    let mut tiny = [0u8; 4];
    // overflow1 return: (1*2+1)*16-1 = 47 for gs=1 non-ascii
    let n = hex_dump_to_buffer(&data, 16, 16, 1, &mut tiny, false);
    assert_eq!(n, 47);
}

#[test]
fn hex_dump_prefix_none() {
    let mut backing = [0u8; 256];
    let mut s = SeqBuf::new(&mut backing);
    let data = [0xdeu8, 0xad];
    assert_eq!(s.hex_dump(b"", 0, 16, 1, &data, 0, 2, false), 0);
    assert_eq!(s.as_slice(), b"de ad\n");
}

#[test]
fn hex_dump_prefix_offset() {
    let mut backing = [0u8; 256];
    let mut s = SeqBuf::new(&mut backing);
    let data = [0xdeu8; 32];
    assert_eq!(s.hex_dump(b"pfx ", 2, 16, 1, &data, 0, 32, false), 0);
    let out = s.as_slice();
    assert!(out.starts_with(b"pfx 00000000: de de"));
    // line 1 is 14 + 47 + 1 = 62 bytes; line 2 starts with offset 0x10
    assert_eq!(&out[62..76], b"pfx 00000010: ");
}

#[test]
fn to_user_negative_cnt() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    s.putmem(b"abcdef");
    let mut dst = [0u8; 8];
    // negative cnt: real copy_to_user fails outright -> -EFAULT
    assert_eq!(s.to_user(&mut dst, 0, -1), -14);
    assert_eq!(dst, [0; 8]);
    // but -EBUSY (start past used) still wins ordering like C
    assert_eq!(s.to_user(&mut dst, 9, -1), -16);
}

#[test]
fn puts_unterminated_slice() {
    let mut backing = [0u8; 8];
    let mut s = SeqBuf::new(&mut backing);
    // slice end is the implicit terminator (C contract needs the NUL)
    assert_eq!(s.puts(b"hi"), 0);
    assert_eq!(s.as_slice(), b"hi");
    assert_eq!(s.buf()[2], 0);
}

#[test]
fn can_fit_huge_len() {
    let mut backing = [0u8; 8];
    let s = SeqBuf::new(&mut backing);
    assert!(!s.can_fit(usize::MAX)); // no wrap to true
    assert!(s.can_fit(8));
}

#[test]
fn groupsize_negative_resets() {
    let mut lb = [0u8; 131];
    let data = [0xabu8, 0xcd];
    // C's int groupsize can't produce sign-extended pow2 negatives;
    // all negatives reset to 1 like upstream
    let n = hex_dump_to_buffer(&data, 2, 16, i64::MIN, &mut lb, false);
    assert_eq!(&lb[..n as usize], b"ab cd");
    let mut lb2 = [0u8; 131];
    let n2 = hex_dump_to_buffer(&data, 2, 16, -4, &mut lb2, false);
    assert_eq!(&lb2[..n2 as usize], b"ab cd");
}

#[test]
fn vprintf_huge_width_clamped() {
    // The real printf engine (kernel lib/vsprintf.c) clamps field width
    // to FIELD_WIDTH_MAX (2^23-1) and precision to PRECISION_MAX, but the
    // literal is parsed by skip_atoi, whose i32 multiply WRAPS: 19 nines
    // wrap to -1981284353, which clamps to -FIELD_WIDTH_MAX, and a
    // negative width pads nothing. Verified against the C harness
    // (vsprintf-gate3): "%9999999999999999999d" -> n=1, "7";
    // "%.9999999999999999999s" -> n=0 (precision wraps negative,
    // clamped to 0). The old interim shim saturated the parse instead,
    // which is why this test used to expect 8388607 / 3.
    let mut dst = [0u8; 64];
    let n = crate::fmt::vsnprintf(&mut dst, b"%9999999999999999999d", &[Arg::I(7)]);
    assert_eq!(n, 1);
    assert_eq!(&dst[..1], b"7");
    // A width that fits i32 but exceeds FIELD_WIDTH_MAX clamps positive.
    let n = crate::fmt::vsnprintf(&mut dst, b"%10000000d", &[Arg::I(7)]);
    assert_eq!(n, (1 << 23) - 1); // would-be length = clamped width
    // buffer is filled and NUL-terminated, no panic
    assert_eq!(dst[63], 0);
    let mut dst2 = [0u8; 64];
    let n2 = crate::fmt::vsnprintf(&mut dst2, b"%.9999999999999999999s", &[Arg::S(b"abc")]);
    assert_eq!(n2, 0);
}

#[test]
fn hex_dump_to_buffer_source_deltas() {
    // groupsize 8: native u64 LE load per group
    let mut lb = [0u8; 131];
    let data = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let n = hex_dump_to_buffer(&data, 8, 16, 8, &mut lb, false);
    assert_eq!(&lb[..n as usize], b"0807060504030201");
    // non-power-of-two groupsize resets to 1 upstream
    let mut lb2 = [0u8; 131];
    let n = hex_dump_to_buffer(&data[..4], 4, 16, 3, &mut lb2, false);
    assert_eq!(&lb2[..n as usize], b"01 02 03 04");
    // groupsize 16 > 8 resets to 1
    let mut lb3 = [0u8; 131];
    let n = hex_dump_to_buffer(&data[..4], 4, 16, 16, &mut lb3, false);
    assert_eq!(&lb3[..n as usize], b"01 02 03 04");
    // len % groupsize != 0 disables grouping ("no mixed size output")
    let mut lb4 = [0u8; 131];
    let n = hex_dump_to_buffer(&data[..6], 6, 16, 4, &mut lb4, false);
    assert_eq!(&lb4[..n as usize], b"01 02 03 04 05 06");
    // len > rowsize clamps to the row
    let mut lb5 = [0u8; 131];
    let big = [0x5au8; 32];
    let n = hex_dump_to_buffer(&big, 20, 16, 1, &mut lb5, false);
    assert_eq!(n, 47);
    // bad rowsize resets to 16
    let mut lb6 = [0u8; 131];
    let n = hex_dump_to_buffer(&data, 8, 8, 1, &mut lb6, false);
    assert_eq!(&lb6[..n as usize], b"01 02 03 04 05 06 07 08");
    // rowsize 32 with an ASCII column: 32*2 + 32/1 + 1 = 97 + 8
    let mut lb7 = [0u8; 160];
    let n = hex_dump_to_buffer(&data, 8, 32, 1, &mut lb7, true);
    assert_eq!(n, 97 + 8);
    assert_eq!(&lb7[97..105], b"........"); // 0x01-0x08 aren't printable
    // zero length: lone NUL, return 0
    let mut lb8 = [0u8; 16];
    let n = hex_dump_to_buffer(&data, 0, 16, 1, &mut lb8, false);
    assert_eq!(n, 0);
    assert_eq!(lb8[0], 0);
    // zero-size linebuf still returns the would-be length
    let n = hex_dump_to_buffer(&data, 8, 16, 1, &mut [], false);
    assert_eq!(n, (2 + 1) * 8 - 1);
}

#[test]
fn hex_to_bin_table() {
    for d in 0..10u8 {
        assert_eq!(hex_to_bin(b'0' + d), d as i32);
    }
    for d in 0..6u8 {
        assert_eq!(hex_to_bin(b'a' + d), (10 + d) as i32);
        assert_eq!(hex_to_bin(b'A' + d), (10 + d) as i32);
    }
    assert_eq!(hex_to_bin(b'g'), -1);
    assert_eq!(hex_to_bin(b'/'), -1);
    assert_eq!(hex_to_bin(b':'), -1);
    assert_eq!(hex_to_bin(0xff), -1);
    let mut dst = [0u8; 4];
    assert_eq!(hex2bin(&mut dst, b"deadbeef", 4), 0);
    assert_eq!(dst, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(hex2bin(&mut dst, b"zz", 1), -22);
    let n = bin2hex(&mut dst, &[0xab, 0x12], 2);
    assert_eq!(n, 4);
    assert_eq!(&dst, b"ab12");
    assert_eq!(HEX_ASC[10], b'a');
    assert_eq!(hex_asc_hi(0xab), b'a');
    assert_eq!(hex_asc_lo(0xab), b'b');
}

#[test]
fn hex_dump_prefix_address() {
    let mut backing = [0u8; 256];
    let mut s = SeqBuf::new(&mut backing);
    let data = [0xabu8; 4];
    assert_eq!(s.hex_dump(b"", 1, 16, 1, &data, 0x1000, 4, false), 0);
    // DUMP_PREFIX_ADDRESS prints "%p" (kernel lib/hexdump.c print_hex_dump),
    // and the kernel %p is the SipHash of the pointer, 16 hex digits, no
    // 0x prefix -- not the raw address the interim shim printed.
    // 000000007835ba40 is the C-verified %p hash of 0x1000.
    assert_eq!(s.as_slice(), b"000000007835ba40: ab ab ab ab\n");
}

#[test]
fn print_seq_ok_and_exact_fill() {
    let mut backing = [0u8; 64];
    let mut mbuf = [0u8; 8];
    let mut m = SeqFile::new(&mut mbuf);
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.puts(b"hello\0"), 0);
    assert_eq!(s.print_seq(&mut m), 0);
    assert_eq!(m.count(), 5);
    assert_eq!(m.as_slice(), b"hello");
    // exact fill overflows: 5 + 3 == 8 is NOT < 8
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.puts(b"xyz\0"), 0);
    assert_eq!(s.print_seq(&mut m), -1);
    assert_eq!(m.count(), 8); // count == size after overflow
}

#[test]
fn print_seq_empty_source() {
    let mut backing = [0u8; 64];
    let mut mbuf = [0u8; 8];
    let mut m = SeqFile::new(&mut mbuf);
    let mut s = SeqBuf::new(&mut backing);
    // drive the sink to full via an overflowing print_seq
    // (3 + 5 == 8): write() alone can never reach count == size
    // under the strict `<` rule
    assert_eq!(m.write(b"123"), 0);
    assert_eq!(s.puts(b"hello\0"), 0);
    assert_eq!(s.print_seq(&mut m), -1);
    assert_eq!(m.count(), 8);
    // empty source into a full sink also overflows: 8 + 0 is NOT < 8
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.print_seq(&mut m), -1);
    // fresh sink, empty source: 0 + 0 < 8
    let mut mbuf2 = [0u8; 8];
    let mut m2 = SeqFile::new(&mut mbuf2);
    assert_eq!(s.print_seq(&mut m2), 0);
    assert_eq!(m2.count(), 0);
}

#[test]
fn seq_write_strict_less() {
    let mut mbuf = [0u8; 8];
    let mut m = SeqFile::new(&mut mbuf);
    assert_eq!(m.write(b"1234567"), 0);
    assert_eq!(m.count(), 7);
    // one more byte would fill exactly: 7 + 1 == 8, not < 8
    assert_eq!(m.write(b"8"), -1);
    assert_eq!(m.count(), 8);
}

#[test]
fn path_escape_space_backslash_and_empty() {
    let mut backing = [0u8; 64];
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.path(b"/a b/c\0", b" \0"), 9);
    assert_eq!(s.as_slice(), b"/a\\040b/c");
    assert_eq!(s.len(), 9);
    // no escapes: verbatim
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.path(b"/a b/c\0", b"\0"), 6);
    assert_eq!(s.as_slice(), b"/a b/c");
    // backslash escapes itself when in the set
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.path(b"/a\\b\0", b"\\\0"), 7);
    assert_eq!(s.as_slice(), b"/a\\134b");
    // empty path: 0 bytes, no overflow
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.path(b"\0", b"\0"), 0);
    assert!(!s.has_overflowed());
}

#[test]
fn path_too_long_and_prefix() {
    let mut backing = [0u8; 64];
    // too long for the tail: -1 + overflow
    let mut s = SeqBuf::with_size(&mut backing, 4);
    assert_eq!(s.path(b"/abcdef\0", b"\0"), -1);
    assert!(s.has_overflowed());
    // path appends after existing content
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(s.puts(b"pre:\0"), 0);
    assert_eq!(s.path(b"/a b\0", b" \0"), 7);
    assert_eq!(s.as_slice(), b"pre:/a\\040b");
}

#[test]
fn mangle_path_escape_room() {
    // escape fits exactly: "/a b" in an 8-byte tail -> "/a\040b" (7)
    let mut tail = [0u8; 8];
    let p = d_path_model(&mut tail, b"/a b\0").unwrap();
    assert_eq!(seq_mangle_path(&mut tail, 0, p, b" \0"), Some(7));
    assert_eq!(&tail[..7], b"/a\\040b");
    // escape runs out of room: "/a " in a 6-byte tail -> None
    let mut tail = [0u8; 6];
    let p = d_path_model(&mut tail, b"/a \0").unwrap();
    assert_eq!(seq_mangle_path(&mut tail, 0, p, b" \0"), None);
}

#[test]
fn bprintf_roundtrip_words_and_render() {
    let mut backing = [0u8; 64];
    let mut bin = [0u32; 16];
    let mut s = SeqBuf::new(&mut backing);
    let w = vbin_printf(&mut bin, b"x=%d y=%s", &[Arg::I(42), Arg::S(b"hi\0")]);
    assert_eq!(w, 2);
    assert_eq!(s.bprintf(b"x=%d y=%s", &bin), 0);
    assert_eq!(s.as_slice(), b"x=42 y=hi");
    assert_eq!(s.len(), 9);
    // 8-byte arg: 2 words; negative renders signed
    let mut s = SeqBuf::new(&mut backing);
    let w = vbin_printf(&mut bin, b"%lld", &[Arg::I(-1)]);
    assert_eq!(w, 2);
    assert_eq!(s.bprintf(b"%lld", &bin), 0);
    assert_eq!(s.as_slice(), b"-1");
    // short/char args pack at their own size: 2 + 1 bytes = 3 -> 1 word
    let mut s = SeqBuf::new(&mut backing);
    let w = vbin_printf(
        &mut bin,
        b"%hd|%hhd",
        &[Arg::I(0x12345), Arg::I(0x1ff)],
    );
    assert_eq!(w, 1);
    assert_eq!(s.bprintf(b"%hd|%hhd", &bin), 0);
    assert_eq!(s.as_slice(), b"9029|-1");
}

#[test]
fn bprintf_star_prec_ptr_null() {
    let mut backing = [0u8; 64];
    let mut bin = [0u32; 16];
    // `*` width from the stream, negative left-justifies
    let mut s = SeqBuf::new(&mut backing);
    let w = vbin_printf(&mut bin, b"%*d", &[Arg::I(-5), Arg::I(42)]);
    assert_eq!(w, 2);
    assert_eq!(s.bprintf(b"%*d", &bin), 0);
    assert_eq!(s.as_slice(), b"42   ");
    // `*` precision -1 clamps to 0 (kernel set_precision; the interim
    // mini-printer kept it as "omitted", glibc semantics); 2 truncates
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%.*s", &[Arg::I(-1), Arg::S(b"abcd\0")]);
    assert_eq!(s.bprintf(b"%.*s", &bin), 0);
    assert_eq!(s.as_slice(), b"");
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%.*s", &[Arg::I(2), Arg::S(b"abcd\0")]);
    assert_eq!(s.bprintf(b"%.*s", &bin), 0);
    assert_eq!(s.as_slice(), b"ab");
    // %p renders the SipHash of the pointer (16 hex digits, no 0x);
    // NULL hashes to all-zeroes, like the kernel
    let mut s = SeqBuf::new(&mut backing);
    let w = vbin_printf(&mut bin, b"p=%p", &[Arg::P(0)]);
    assert_eq!(w, 2);
    assert_eq!(s.bprintf(b"p=%p", &bin), 0);
    assert_eq!(s.as_slice(), b"p=0000000000000000");
    // NULL %s records as "(null)"
    let mut s = SeqBuf::new(&mut backing);
    let w = vbin_printf(&mut bin, b"s=%s", &[Arg::Null]);
    assert_eq!(w, 2);
    assert_eq!(s.bprintf(b"s=%s", &bin), 0);
    assert_eq!(s.as_slice(), b"s=(null)");
}

#[test]
fn bprintf_edge_and_overflow() {
    let mut backing = [0u8; 64];
    let mut bin = [0u32; 16];
    // trailing '%' and unknown conversions save no arg
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(vbin_printf(&mut bin, b"ab%", &[]), 0);
    assert_eq!(s.bprintf(b"ab%", &bin), 0);
    assert_eq!(s.as_slice(), b"ab");
    let mut s = SeqBuf::new(&mut backing);
    assert_eq!(vbin_printf(&mut bin, b"%q", &[]), 0);
    assert_eq!(s.bprintf(b"%q", &bin), 0);
    // unknown conversion is FORMAT_STATE_INVALID upstream: bstr_printf
    // stops there and prints nothing for the spec (the interim
    // mini-printer echoed "%q")
    assert_eq!(s.as_slice(), b"");
    // encoder overflow: would-be count, buffer untouched
    let mut small = [0u32; 1];
    assert_eq!(
        vbin_printf(&mut small, b"x=%d y=%u", &[Arg::I(1), Arg::U(2)]),
        2
    );
    // bprintf overflow behaves like printf
    let mut s = SeqBuf::with_size(&mut backing, 4);
    vbin_printf(&mut bin, b"x=%d", &[Arg::I(42)]);
    assert_eq!(s.bprintf(b"x=%d", &bin), -1);
    assert!(s.has_overflowed());
    assert_eq!(&backing[..4], b"x=4\0");
    // bstr_printf would-be length counts past the end
    let mut dst = [0u8; 4];
    let n = bstr_printf(&mut dst, b"x=%d", &bin);
    assert_eq!(n, 4);
    assert_eq!(&dst, b"x=4\0");
}

#[test]
fn fmt_null_string_renders_null() {
    let mut dst = [0u8; 16];
    let n = crate::fmt::vsnprintf(&mut dst, b"s=%s", &[Arg::Null]);
    assert_eq!(n, 8);
    assert_eq!(&dst[..9], b"s=(null)\0");
}

#[test]
fn bprintf_str_width_prec_flags() {
    // %s renders through the rebuilt spec: numeric width, '-' flag
    // and numeric precision all apply (the C side renders %s via
    // vsnprintf, not inline).
    let mut backing = [0u8; 64];
    let mut bin = [0u32; 16];
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%10s", &[Arg::S(b"ab\0")]);
    assert_eq!(s.bprintf(b"%10s", &bin), 0);
    assert_eq!(s.as_slice(), b"        ab");
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%-10s", &[Arg::S(b"ab\0")]);
    assert_eq!(s.bprintf(b"%-10s", &bin), 0);
    assert_eq!(s.as_slice(), b"ab        ");
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%.2s", &[Arg::S(b"abcd\0")]);
    assert_eq!(s.bprintf(b"%.2s", &bin), 0);
    assert_eq!(s.as_slice(), b"ab");
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%-10.2s|", &[Arg::S(b"abcd\0")]);
    assert_eq!(s.bprintf(b"%-10.2s|", &bin), 0);
    assert_eq!(s.as_slice(), b"ab        |");
    // the do_bprintf case-11 shape: "%-10.5s" with a longer string
    let mut s = SeqBuf::new(&mut backing);
    vbin_printf(&mut bin, b"%.8x:%-10.5s|", &[Arg::U(0xab), Arg::S(b"hello world\0")]);
    assert_eq!(s.bprintf(b"%.8x:%-10.5s|", &bin), 0);
    assert_eq!(s.as_slice(), b"000000ab:hello     |");
}
