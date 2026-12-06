//! Per-index action stubs + tables for the five grammars.
//! The decoder's asn1_action_t carries no action index, so each
//! table slot gets its own stub closing over the index (as in C).
use super::port::*;

// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn mscode_act_0(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(0, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn mscode_act_1(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(1, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn mscode_act_2(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(2, hdrlen, tag, value, vlen)
}
pub static MSCODE_ACTIONS: [ActionFn; 3] = [mscode_act_0, mscode_act_1, mscode_act_2];

// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_0(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(0, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_1(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(1, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_2(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(2, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_3(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(3, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_4(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(4, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_5(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(5, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_6(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(6, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_7(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(7, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_8(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(8, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_9(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(9, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_10(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(10, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_11(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(11, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_12(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(12, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_13(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(13, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_14(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(14, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_15(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(15, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs7_act_16(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(16, hdrlen, tag, value, vlen)
}
pub static PKCS7_ACTIONS: [ActionFn; 17] = [
    pkcs7_act_0,
    pkcs7_act_1,
    pkcs7_act_2,
    pkcs7_act_3,
    pkcs7_act_4,
    pkcs7_act_5,
    pkcs7_act_6,
    pkcs7_act_7,
    pkcs7_act_8,
    pkcs7_act_9,
    pkcs7_act_10,
    pkcs7_act_11,
    pkcs7_act_12,
    pkcs7_act_13,
    pkcs7_act_14,
    pkcs7_act_15,
    pkcs7_act_16,
];

// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs8_act_0(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(0, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs8_act_1(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(1, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs8_act_2(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(2, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn pkcs8_act_3(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(3, hdrlen, tag, value, vlen)
}
pub static PKCS8_ACTIONS: [ActionFn; 4] = [pkcs8_act_0, pkcs8_act_1, pkcs8_act_2, pkcs8_act_3];

// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_akid_act_0(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(0, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_akid_act_1(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(1, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_akid_act_2(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(2, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_akid_act_3(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(3, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_akid_act_4(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(4, hdrlen, tag, value, vlen)
}
pub static X509_AKID_ACTIONS: [ActionFn; 5] = [
    x509_akid_act_0,
    x509_akid_act_1,
    x509_akid_act_2,
    x509_akid_act_3,
    x509_akid_act_4,
];

// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_0(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(0, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_1(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(1, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_2(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(2, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_3(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(3, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_4(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(4, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_5(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(5, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_6(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(6, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_7(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(7, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_8(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(8, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_9(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(9, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_10(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(10, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_11(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(11, hdrlen, tag, value, vlen)
}
// SAFETY: harness-only stub; the decoder calls it with a slice inside
// the data buffer it was given.
unsafe extern "C" fn x509_act_12(
    _ctx: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32 {
    crate::act_record(12, hdrlen, tag, value, vlen)
}
pub static X509_ACTIONS: [ActionFn; 13] = [
    x509_act_0,
    x509_act_1,
    x509_act_2,
    x509_act_3,
    x509_act_4,
    x509_act_5,
    x509_act_6,
    x509_act_7,
    x509_act_8,
    x509_act_9,
    x509_act_10,
    x509_act_11,
    x509_act_12,
];
