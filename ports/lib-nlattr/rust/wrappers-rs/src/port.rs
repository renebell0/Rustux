//! Rust port of the pure netlink attribute validation/parse core
//! (`core/nlattr.inc`, itself extracted verbatim from
//! `net/netlink/af_netlink.c` + `include/net/netlink.h` +
//! `include/uapi/linux/netlink.h`).
//!
//! Model: C `struct nlattr *` pointers are byte offsets into a caller
//! buffer (`buf`); `head` arguments are absolute offsets, so nested
//! payloads are just offsets inside the same buffer. Policy pointer
//! payloads (nested_policy / range / range_signed / reject_message /
//! validate fn) are represented by [`PolU`] variants; scalar union
//! payloads (strict_start_type / bitfield32_valid / mask / {min,max})
//! are the raw 8 union bytes as a little-endian u64.
//!
//! `memcmp` semantics: upstream's return value is unspecified (sign
//! only); the C harness pins `rustux_memcmp` (first-differing-byte
//! delta) and this port mirrors it exactly.

pub const NLA_HDRLEN: usize = 4;
const NLA_ALIGNTO: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;
pub const NLA_F_NESTED: u16 = 0x8000;
pub const NLA_F_NET_BYTEORDER: u16 = 0x4000;
const MAX_POLICY_RECURSION_DEPTH: usize = 10;

pub const NLA_UNSPEC: u8 = 0;
pub const NLA_U8: u8 = 1;
pub const NLA_U16: u8 = 2;
pub const NLA_U32: u8 = 3;
pub const NLA_U64: u8 = 4;
pub const NLA_STRING: u8 = 5;
pub const NLA_FLAG: u8 = 6;
pub const NLA_MSECS: u8 = 7;
pub const NLA_NESTED: u8 = 8;
pub const NLA_NESTED_ARRAY: u8 = 9;
pub const NLA_NUL_STRING: u8 = 10;
pub const NLA_BINARY: u8 = 11;
pub const NLA_S8: u8 = 12;
pub const NLA_S16: u8 = 13;
pub const NLA_S32: u8 = 14;
pub const NLA_S64: u8 = 15;
pub const NLA_BITFIELD32: u8 = 16;
pub const NLA_REJECT: u8 = 17;
pub const NLA_BE16: u8 = 18;
pub const NLA_BE32: u8 = 19;
pub const NLA_SINT: u8 = 20;
pub const NLA_UINT: u8 = 21;
pub const NLA_TYPE_MAX: u8 = 21;

pub const NLA_VALIDATE_NONE: u8 = 0;
pub const NLA_VALIDATE_RANGE: u8 = 1;
pub const NLA_VALIDATE_RANGE_WARN_TOO_LONG: u8 = 2;
pub const NLA_VALIDATE_MIN: u8 = 3;
pub const NLA_VALIDATE_MAX: u8 = 4;
pub const NLA_VALIDATE_MASK: u8 = 5;
pub const NLA_VALIDATE_RANGE_PTR: u8 = 6;
pub const NLA_VALIDATE_FUNCTION: u8 = 7;

pub const NL_VALIDATE_LIBERAL: u32 = 0;
pub const NL_VALIDATE_TRAILING: u32 = 1 << 0;
pub const NL_VALIDATE_MAXTYPE: u32 = 1 << 1;
pub const NL_VALIDATE_UNSPEC: u32 = 1 << 2;
pub const NL_VALIDATE_STRICT_ATTRS: u32 = 1 << 3;
pub const NL_VALIDATE_NESTED: u32 = 1 << 4;
pub const NL_VALIDATE_DEPRECATED_STRICT: u32 = NL_VALIDATE_TRAILING | NL_VALIDATE_MAXTYPE;
pub const NL_VALIDATE_STRICT: u32 = NL_VALIDATE_TRAILING
    | NL_VALIDATE_MAXTYPE
    | NL_VALIDATE_UNSPEC
    | NL_VALIDATE_STRICT_ATTRS
    | NL_VALIDATE_NESTED;

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const E2BIG: i64 = 7;

pub fn nla_align(len: usize) -> usize {
    (len + NLA_ALIGNTO - 1) & !(NLA_ALIGNTO - 1)
}

fn rd_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Raw `nla->nla_len` field (includes header).
pub fn nla_len_field(buf: &[u8], off: usize) -> u16 {
    rd_u16(buf, off)
}
/// Raw `nla->nla_type` field (includes flag bits).
pub fn nla_type_field(buf: &[u8], off: usize) -> u16 {
    rd_u16(buf, off + 2)
}
/// `nla_type()`: type with NLA_F_* bits masked off.
pub fn nla_type(buf: &[u8], off: usize) -> u16 {
    nla_type_field(buf, off) & NLA_TYPE_MASK
}
/// `nla_len()`: payload length; u16 wraparound mirrors C's u16 return
/// (a field < NLA_HDRLEN yields a huge payload length, but `nla_ok`
/// keeps such attrs out of every iteration).
pub fn nla_len(buf: &[u8], off: usize) -> u16 {
    nla_len_field(buf, off).wrapping_sub(NLA_HDRLEN as u16)
}
/// `nla_ok()`: rem/field checks in C's short-circuit order so the
/// header is only read when `remaining >= sizeof(struct nlattr)`.
pub fn nla_ok(buf: &[u8], off: usize, rem: i64) -> bool {
    if rem < NLA_HDRLEN as i64 {
        return false;
    }
    let field = nla_len_field(buf, off) as i64;
    field >= NLA_HDRLEN as i64 && field <= rem
}

/* ---------------- scalar getters ---------------- */

pub fn nla_get_u8(buf: &[u8], off: usize) -> u64 {
    buf[off + NLA_HDRLEN] as u64
}
pub fn nla_get_u16(buf: &[u8], off: usize) -> u64 {
    rd_u16(buf, off + NLA_HDRLEN) as u64
}
pub fn nla_get_u32(buf: &[u8], off: usize) -> u64 {
    rd_u32(buf, off + NLA_HDRLEN) as u64
}
pub fn nla_get_s8(buf: &[u8], off: usize) -> i64 {
    buf[off + NLA_HDRLEN] as i8 as i64
}
pub fn nla_get_s16(buf: &[u8], off: usize) -> i64 {
    rd_u16(buf, off + NLA_HDRLEN) as i16 as i64
}
pub fn nla_get_s32(buf: &[u8], off: usize) -> i64 {
    rd_u32(buf, off + NLA_HDRLEN) as i32 as i64
}
/// Raw `nla_get_be16`/`nla_get_be32` loads (no swap — callers apply
/// `ntohs`/`ntohl` exactly like upstream).
pub fn nla_get_be16(buf: &[u8], off: usize) -> u64 {
    rd_u16(buf, off + NLA_HDRLEN) as u64
}
pub fn nla_get_be32(buf: &[u8], off: usize) -> u64 {
    rd_u32(buf, off + NLA_HDRLEN) as u64
}

/// `nla_memcpy`-based fixed-width load: copies min(count, payload)
/// bytes then zero-pads — used by nla_get_u64/s64/sint.
fn payload_int(buf: &[u8], off: usize, count: usize) -> u64 {
    let n = (nla_len(buf, off) as usize).min(count);
    let mut v = 0u64;
    for i in 0..n {
        v |= (buf[off + NLA_HDRLEN + i] as u64) << (8 * i);
    }
    v
}
pub fn nla_get_u64(buf: &[u8], off: usize) -> u64 {
    payload_int(buf, off, 8)
}
pub fn nla_get_s64(buf: &[u8], off: usize) -> i64 {
    payload_int(buf, off, 8) as i64
}
pub fn nla_get_uint(buf: &[u8], off: usize) -> u64 {
    if nla_len(buf, off) == 4 {
        nla_get_u32(buf, off)
    } else {
        nla_get_u64(buf, off)
    }
}
pub fn nla_get_sint(buf: &[u8], off: usize) -> i64 {
    if nla_len(buf, off) == 4 {
        nla_get_s32(buf, off)
    } else {
        nla_get_s64(buf, off)
    }
}

/* ---------------- policy model ---------------- */

#[derive(Clone, Copy, Debug)]
pub struct RangeU {
    pub min: u64,
    pub max: u64,
}
#[derive(Clone, Copy, Debug)]
pub struct RangeS {
    pub min: i64,
    pub max: i64,
}

/// The `nla_policy` union payload.
#[derive(Clone, Copy)]
pub enum PolU {
    /// All-scalar union: raw 8 bytes, little-endian. Covers
    /// strict_start_type (u16@0), {s16 min,s16 max} (@0/@2),
    /// bitfield32_valid/mask (u32@0), and the all-zero case.
    Scalar(u64),
    /// `.nested_policy`
    Nested(&'static [NlaPolicy]),
    /// `.range`
    RangeU(RangeU),
    /// `.range_signed`
    RangeS(RangeS),
    /// `.reject_message`
    Reject(&'static str),
}

#[derive(Clone, Copy)]
pub struct NlaPolicy {
    pub typ: u8,
    pub vt: u8,
    pub len: u16,
    pub u: PolU,
}

/// `sp` helper: pack {s16 min, s16 max} the way C lays them out in the
/// union's first four bytes (little-endian host).
pub const fn sp(min: i16, max: i16) -> u64 {
    (min as u16 as u64) | ((max as u16 as u64) << 16)
}

impl NlaPolicy {
    /// `policy[0].strict_start_type` — only ever read on scalar/empty
    /// payloads (harness `pol0_ptrish` keeps pointer payloads out of
    /// slot 0); pointer variants are unreachable by construction.
    fn sst(&self) -> u16 {
        match self.u {
            PolU::Scalar(b) => b as u16,
            _ => unreachable!("pointer payload read as strict_start_type"),
        }
    }
    fn scalar(&self) -> u64 {
        match self.u {
            PolU::Scalar(b) => b,
            _ => unreachable!("pointer payload read as scalar union"),
        }
    }
    fn bf_valid(&self) -> u32 {
        self.scalar() as u32
    }
    fn mask(&self) -> u64 {
        self.scalar() & 0xffff_ffff
    }
    fn min_s16(&self) -> i16 {
        (self.scalar() & 0xffff) as u16 as i16
    }
    fn max_s16(&self) -> i16 {
        ((self.scalar() >> 16) & 0xffff) as u16 as i16
    }
    /// `range->min = pt->min`: s16 -> u64 sign-extends through int.
    fn min_u64(&self) -> u64 {
        self.min_s16() as i64 as u64
    }
    fn max_u64(&self) -> u64 {
        self.max_s16() as i64 as u64
    }
    fn min_i64(&self) -> i64 {
        self.min_s16() as i64
    }
    fn max_i64(&self) -> i64 {
        self.max_s16() as i64
    }
    fn nested(&self) -> Option<&'static [NlaPolicy]> {
        match self.u {
            PolU::Nested(p) => Some(p),
            _ => None,
        }
    }
    fn range_u(&self) -> RangeU {
        match self.u {
            PolU::RangeU(r) => r,
            _ => unreachable!("non-range payload"),
        }
    }
    fn range_s(&self) -> RangeS {
        match self.u {
            PolU::RangeS(r) => r,
            _ => unreachable!("non-range payload"),
        }
    }
    fn reject(&self) -> Option<&'static str> {
        match self.u {
            PolU::Reject(s) => Some(s),
            _ => None,
        }
    }
    /// `.validate` fn pointer — NULL for every policy in this port.
    fn validate_fn(&self) -> bool {
        false
    }
}

/* ---------------- extack model ---------------- */

/// `struct netlink_ext_ack` fields this core can observe. `bad_attr`
/// is the absolute offset into the attribute buffer; `pol` records the
/// offending policy entry's (type, validation_type) — exactly what the
/// harness mixes.
#[derive(Default)]
pub struct ExtAck {
    pub msg: Option<&'static str>,
    pub bad_attr: Option<usize>,
    pub pol: Option<(u8, u8)>,
}

fn set_msg(ex: &mut ExtAck, msg: &'static str) {
    ex.msg = Some(msg);
}
fn set_bad_attr(ex: &mut ExtAck, off: usize) {
    ex.bad_attr = Some(off);
    ex.pol = None;
}
fn set_err_attr_pol(ex: &mut ExtAck, off: usize, pt: &NlaPolicy, msg: &'static str) {
    ex.msg = Some(msg);
    ex.bad_attr = Some(off);
    ex.pol = Some((pt.typ, pt.vt));
}
fn set_err_attr(ex: &mut ExtAck, off: usize, msg: &'static str) {
    ex.msg = Some(msg);
    ex.bad_attr = Some(off);
    ex.pol = None;
}

/* ---------------- fixed-width attribute tables ---------------- */

static NLA_ATTR_LEN: [u8; 22] = {
    let mut t = [0u8; 22];
    t[NLA_U8 as usize] = 1;
    t[NLA_U16 as usize] = 2;
    t[NLA_U32 as usize] = 4;
    t[NLA_U64 as usize] = 8;
    t[NLA_S8 as usize] = 1;
    t[NLA_S16 as usize] = 2;
    t[NLA_S32 as usize] = 4;
    t[NLA_S64 as usize] = 8;
    t[NLA_BE16 as usize] = 2;
    t[NLA_BE32 as usize] = 4;
    t
};
static NLA_ATTR_MINLEN: [u8; 22] = {
    let mut t = [0u8; 22];
    t[NLA_U8 as usize] = 1;
    t[NLA_U16 as usize] = 2;
    t[NLA_U32 as usize] = 4;
    t[NLA_U64 as usize] = 8;
    t[NLA_MSECS as usize] = 8;
    t[NLA_NESTED as usize] = NLA_HDRLEN as u8;
    t[NLA_S8 as usize] = 1;
    t[NLA_S16 as usize] = 2;
    t[NLA_S32 as usize] = 4;
    t[NLA_S64 as usize] = 8;
    t[NLA_BE16 as usize] = 2;
    t[NLA_BE32 as usize] = 4;
    t
};

/* ---------------- validation core ---------------- */

fn validate_nla_bitfield32(buf: &[u8], off: usize, valid_flags_mask: u32) -> i32 {
    if valid_flags_mask == 0 {
        return -EINVAL;
    }
    let value = rd_u32(buf, off + NLA_HDRLEN);
    let selector = rd_u32(buf, off + NLA_HDRLEN + 4);
    if selector & !valid_flags_mask != 0 {
        return -EINVAL;
    }
    if value & !valid_flags_mask != 0 {
        return -EINVAL;
    }
    if value & !selector != 0 {
        return -EINVAL;
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn nla_validate_array(
    buf: &[u8],
    head: usize,
    len: i64,
    maxtype: i64,
    policy: &[NlaPolicy],
    extack: &mut ExtAck,
    validate: u32,
    depth: usize,
) -> i32 {
    let mut rem = len;
    let mut pos = head;
    while nla_ok(buf, pos, rem) {
        let plen = nla_len(buf, pos) as i64;
        if plen == 0 {
            // continue
        } else {
            if plen < NLA_HDRLEN as i64 {
                set_err_attr_pol(extack, pos, &policy[0], "Array element too short");
                return -ERANGE;
            }
            let ret = validate_parse(
                buf,
                pos + NLA_HDRLEN,
                plen,
                maxtype,
                Some(policy),
                validate,
                extack,
                None,
                depth + 1,
            );
            if ret < 0 {
                return ret;
            }
        }
        let t = nla_align(nla_len_field(buf, pos) as usize);
        rem -= t as i64;
        pos += t;
    }
    0
}

pub fn get_range_unsigned(pt: &NlaPolicy) -> RangeU {
    let mut range = RangeU { min: 0, max: 0 };
    match pt.typ {
        NLA_U8 => range.max = u8::MAX as u64,
        NLA_U16 | NLA_BE16 | NLA_BINARY => range.max = u16::MAX as u64,
        NLA_U32 | NLA_BE32 => range.max = u32::MAX as u64,
        NLA_U64 | NLA_UINT | NLA_MSECS => range.max = u64::MAX,
        _ => return range, // WARN_ON_ONCE(1); return — max left as caller's
    }
    match pt.vt {
        NLA_VALIDATE_RANGE | NLA_VALIDATE_RANGE_WARN_TOO_LONG => {
            range.min = pt.min_u64();
            range.max = pt.max_u64();
        }
        NLA_VALIDATE_RANGE_PTR => range = pt.range_u(),
        NLA_VALIDATE_MIN => range.min = pt.min_u64(),
        NLA_VALIDATE_MAX => range.max = pt.max_u64(),
        _ => {}
    }
    range
}

fn nla_validate_range_unsigned(
    buf: &[u8],
    pt: &NlaPolicy,
    off: usize,
    extack: &mut ExtAck,
    validate: u32,
) -> i32 {
    let value: u64 = match pt.typ {
        NLA_U8 => nla_get_u8(buf, off),
        NLA_U16 => nla_get_u16(buf, off),
        NLA_U32 => nla_get_u32(buf, off),
        NLA_U64 => nla_get_u64(buf, off),
        NLA_UINT => nla_get_uint(buf, off),
        NLA_MSECS => nla_get_u64(buf, off),
        NLA_BINARY => nla_len(buf, off) as u64,
        NLA_BE16 => (nla_get_be16(buf, off) as u16).swap_bytes() as u64,
        NLA_BE32 => (nla_get_be32(buf, off) as u32).swap_bytes() as u64,
        _ => return -EINVAL,
    };

    let range = get_range_unsigned(pt);

    if pt.vt == NLA_VALIDATE_RANGE_WARN_TOO_LONG && pt.typ == NLA_BINARY && value > range.max {
        // pr_warn_ratelimited — no-op
        if validate & NL_VALIDATE_STRICT_ATTRS != 0 {
            set_err_attr_pol(extack, off, pt, "invalid attribute length");
            return -EINVAL;
        }
        return 0;
    }

    if value < range.min || value > range.max {
        if pt.typ == NLA_BINARY {
            set_err_attr_pol(extack, off, pt, "binary attribute size out of range");
        } else {
            set_err_attr_pol(extack, off, pt, "integer out of range");
        }
        return -ERANGE;
    }
    0
}

pub fn get_range_signed(pt: &NlaPolicy) -> RangeS {
    let mut range = RangeS { min: 0, max: 0 };
    match pt.typ {
        NLA_S8 => {
            range.min = i8::MIN as i64;
            range.max = i8::MAX as i64;
        }
        NLA_S16 => {
            range.min = i16::MIN as i64;
            range.max = i16::MAX as i64;
        }
        NLA_S32 => {
            range.min = i32::MIN as i64;
            range.max = i32::MAX as i64;
        }
        NLA_S64 | NLA_SINT => {
            range.min = i64::MIN;
            range.max = i64::MAX;
        }
        _ => return range, // WARN_ON_ONCE(1); return
    }
    match pt.vt {
        NLA_VALIDATE_RANGE => {
            range.min = pt.min_i64();
            range.max = pt.max_i64();
        }
        NLA_VALIDATE_RANGE_PTR => range = pt.range_s(),
        NLA_VALIDATE_MIN => range.min = pt.min_i64(),
        NLA_VALIDATE_MAX => range.max = pt.max_i64(),
        _ => {}
    }
    range
}

fn nla_validate_int_range_signed(
    buf: &[u8],
    pt: &NlaPolicy,
    off: usize,
    extack: &mut ExtAck,
) -> i32 {
    let value: i64 = match pt.typ {
        NLA_S8 => nla_get_s8(buf, off),
        NLA_S16 => nla_get_s16(buf, off),
        NLA_S32 => nla_get_s32(buf, off),
        NLA_S64 => nla_get_s64(buf, off),
        NLA_SINT => nla_get_sint(buf, off),
        _ => return -EINVAL,
    };
    let range = get_range_signed(pt);
    if value < range.min || value > range.max {
        set_err_attr_pol(extack, off, pt, "integer out of range");
        return -ERANGE;
    }
    0
}

fn nla_validate_int_range(
    buf: &[u8],
    pt: &NlaPolicy,
    off: usize,
    extack: &mut ExtAck,
    validate: u32,
) -> i32 {
    match pt.typ {
        NLA_U8 | NLA_U16 | NLA_U32 | NLA_U64 | NLA_UINT | NLA_MSECS | NLA_BINARY | NLA_BE16
        | NLA_BE32 => nla_validate_range_unsigned(buf, pt, off, extack, validate),
        NLA_S8 | NLA_S16 | NLA_S32 | NLA_S64 | NLA_SINT => {
            nla_validate_int_range_signed(buf, pt, off, extack)
        }
        _ => -EINVAL, // WARN_ON(1)
    }
}

fn nla_validate_mask(buf: &[u8], pt: &NlaPolicy, off: usize, extack: &mut ExtAck) -> i32 {
    let value: u64 = match pt.typ {
        NLA_U8 => nla_get_u8(buf, off),
        NLA_U16 => nla_get_u16(buf, off),
        NLA_U32 => nla_get_u32(buf, off),
        NLA_U64 => nla_get_u64(buf, off),
        NLA_UINT => nla_get_uint(buf, off),
        NLA_BE16 => (nla_get_be16(buf, off) as u16).swap_bytes() as u64,
        NLA_BE32 => (nla_get_be32(buf, off) as u32).swap_bytes() as u64,
        _ => return -EINVAL,
    };
    if value & !pt.mask() != 0 {
        set_err_attr(extack, off, "reserved bit set");
        return -EINVAL;
    }
    0
}

fn validate_nla(
    buf: &[u8],
    off: usize,
    maxtype: i64,
    policy: &[NlaPolicy],
    validate: u32,
    extack: &mut ExtAck,
    depth: usize,
) -> i32 {
    let mut validate = validate;
    let strict_start_type = policy[0].sst();
    let mut attrlen = nla_len(buf, off) as i64;
    let ntype = nla_type(buf, off) as i64;
    let mut err = -ERANGE;

    if strict_start_type != 0 && ntype >= strict_start_type as i64 {
        validate |= NL_VALIDATE_STRICT;
    }

    if ntype <= 0 || ntype > maxtype {
        return 0;
    }
    // array_index_nospec is the identity here (ntype <= maxtype).
    let pt = &policy[ntype as usize];
    debug_assert!(pt.typ <= NLA_TYPE_MAX);

    if NLA_ATTR_LEN[pt.typ as usize] != 0 && attrlen != NLA_ATTR_LEN[pt.typ as usize] as i64 {
        // pr_warn_ratelimited — no-op
        if validate & NL_VALIDATE_STRICT_ATTRS != 0 {
            set_err_attr_pol(extack, off, pt, "invalid attribute length");
            return -EINVAL;
        }
    }

    if validate & NL_VALIDATE_NESTED != 0 {
        let raw = nla_type_field(buf, off);
        if (pt.typ == NLA_NESTED || pt.typ == NLA_NESTED_ARRAY) && raw & NLA_F_NESTED == 0 {
            set_err_attr_pol(extack, off, pt, "NLA_F_NESTED is missing");
            return -EINVAL;
        }
        if pt.typ != NLA_NESTED
            && pt.typ != NLA_NESTED_ARRAY
            && pt.typ != NLA_UNSPEC
            && raw & NLA_F_NESTED != 0
        {
            set_err_attr_pol(extack, off, pt, "NLA_F_NESTED not expected");
            return -EINVAL;
        }
    }

    match pt.typ {
        NLA_REJECT => {
            if let Some(msg) = pt.reject() {
                set_bad_attr(extack, off);
                extack.msg = Some(msg);
                return -EINVAL;
            }
            err = -EINVAL;
            // goto out_err
            set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
            return err;
        }
        NLA_FLAG => {
            if attrlen > 0 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
        }
        NLA_SINT | NLA_UINT => {
            if attrlen != 4 && attrlen != 8 {
                set_err_attr_pol(extack, off, pt, "invalid attribute length");
                return -EINVAL;
            }
        }
        NLA_BITFIELD32 => {
            if attrlen != 8 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
            err = validate_nla_bitfield32(buf, off, pt.bf_valid());
            if err != 0 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
        }
        NLA_NUL_STRING => {
            let minlen = if pt.len != 0 {
                attrlen.min(pt.len as i64 + 1)
            } else {
                attrlen
            };
            let found = minlen > 0
                && buf[off + NLA_HDRLEN..off + NLA_HDRLEN + minlen as usize].contains(&0);
            if !found {
                err = -EINVAL;
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
            // fallthrough to NLA_STRING
            if attrlen < 1 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
            if pt.len != 0 {
                if buf[off + NLA_HDRLEN + attrlen as usize - 1] == 0 {
                    attrlen -= 1;
                }
                if attrlen > pt.len as i64 {
                    set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                    return err;
                }
            }
        }
        NLA_STRING => {
            if attrlen < 1 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
            if pt.len != 0 {
                if buf[off + NLA_HDRLEN + attrlen as usize - 1] == 0 {
                    attrlen -= 1;
                }
                if attrlen > pt.len as i64 {
                    set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                    return err;
                }
            }
        }
        NLA_BINARY => {
            if pt.len != 0 && attrlen > pt.len as i64 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
        }
        NLA_NESTED => {
            if attrlen == 0 {
                // break
            } else {
                if attrlen < NLA_HDRLEN as i64 {
                    set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                    return err;
                }
                if let Some(sub) = pt.nested() {
                    let r = validate_parse(
                        buf,
                        off + NLA_HDRLEN,
                        attrlen,
                        pt.len as i64,
                        Some(sub),
                        validate,
                        extack,
                        None,
                        depth + 1,
                    );
                    if r < 0 {
                        return r;
                    }
                }
            }
        }
        NLA_NESTED_ARRAY => {
            if attrlen == 0 {
                // break
            } else {
                if attrlen < NLA_HDRLEN as i64 {
                    set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                    return err;
                }
                if let Some(sub) = pt.nested() {
                    let r = nla_validate_array(
                        buf,
                        off + NLA_HDRLEN,
                        attrlen,
                        pt.len as i64,
                        sub,
                        extack,
                        validate,
                        depth,
                    );
                    if r < 0 {
                        return r;
                    }
                }
            }
        }
        NLA_UNSPEC => {
            if validate & NL_VALIDATE_UNSPEC != 0 {
                set_err_attr(extack, off, "Unsupported attribute");
                return -EINVAL;
            }
            if attrlen < pt.len as i64 {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
        }
        _ => {
            let minlen = if pt.len != 0 {
                pt.len as i64
            } else {
                NLA_ATTR_MINLEN[pt.typ as usize] as i64
            };
            if attrlen < minlen {
                set_err_attr_pol(extack, off, pt, "Attribute failed policy validation");
                return err;
            }
        }
    }

    match pt.vt {
        NLA_VALIDATE_NONE => {}
        NLA_VALIDATE_RANGE_PTR
        | NLA_VALIDATE_RANGE
        | NLA_VALIDATE_RANGE_WARN_TOO_LONG
        | NLA_VALIDATE_MIN
        | NLA_VALIDATE_MAX => {
            let r = nla_validate_int_range(buf, pt, off, extack, validate);
            if r != 0 {
                return r;
            }
        }
        NLA_VALIDATE_MASK => {
            let r = nla_validate_mask(buf, pt, off, extack);
            if r != 0 {
                return r;
            }
        }
        NLA_VALIDATE_FUNCTION if pt.validate_fn() => {
            unreachable!("no validate fns in this port");
        }
        _ => {}
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn validate_parse(
    buf: &[u8],
    head: usize,
    len: i64,
    maxtype: i64,
    policy: Option<&[NlaPolicy]>,
    validate: u32,
    extack: &mut ExtAck,
    mut tb: Option<&mut [Option<usize>]>,
    depth: usize,
) -> i32 {
    if depth >= MAX_POLICY_RECURSION_DEPTH {
        set_msg(extack, "allowed policy recursion depth exceeded");
        return -EINVAL;
    }

    if let Some(t) = tb.as_mut() {
        let n = (maxtype + 1).clamp(0, 64) as usize;
        for e in t.iter_mut().take(n) {
            *e = None;
        }
    }

    let mut rem = len;
    let mut pos = head;
    while nla_ok(buf, pos, rem) {
        let ntype = nla_type(buf, pos) as i64;
        if ntype == 0 || ntype > maxtype {
            if validate & NL_VALIDATE_MAXTYPE != 0 {
                set_err_attr(extack, pos, "Unknown attribute type");
                return -EINVAL;
            }
            // continue
        } else {
            if let Some(pol) = policy {
                let r = validate_nla(buf, pos, maxtype, pol, validate, extack, depth);
                if r < 0 {
                    return r;
                }
            }
            if let Some(t) = tb.as_mut() {
                t[ntype as usize] = Some(pos);
            }
        }
        let t = nla_align(nla_len_field(buf, pos) as usize);
        rem -= t as i64;
        pos += t;
    }

    if rem > 0 {
        // pr_warn_ratelimited — no-op
        set_msg(extack, "bytes leftover after parsing attributes");
        if validate & NL_VALIDATE_TRAILING != 0 {
            return -EINVAL;
        }
    }
    0
}

/// `__nla_validate`
pub fn nla_validate(
    buf: &[u8],
    head: usize,
    len: i64,
    maxtype: i64,
    policy: Option<&[NlaPolicy]>,
    validate: u32,
    extack: &mut ExtAck,
) -> i32 {
    validate_parse(buf, head, len, maxtype, policy, validate, extack, None, 0)
}

/// `nla_policy_len`
pub fn nla_policy_len(p: &[NlaPolicy], n: i64) -> i32 {
    let mut len = 0i64;
    for e in p.iter().take(n.max(0) as usize) {
        let payload = if e.len != 0 {
            e.len as i64
        } else {
            let l = NLA_ATTR_LEN[e.typ as usize] as i64;
            if l != 0 {
                l
            } else {
                NLA_ATTR_MINLEN[e.typ as usize] as i64
            }
        };
        if payload != 0 {
            len += nla_align(NLA_HDRLEN + payload as usize) as i64;
        }
    }
    len as i32
}

/// `__nla_parse`
#[allow(clippy::too_many_arguments)]
pub fn nla_parse(
    buf: &[u8],
    tb: &mut [Option<usize>; 64],
    maxtype: i64,
    head: usize,
    len: i64,
    policy: Option<&[NlaPolicy]>,
    validate: u32,
    extack: &mut ExtAck,
) -> i32 {
    validate_parse(
        buf,
        head,
        len,
        maxtype,
        policy,
        validate,
        extack,
        Some(&mut tb[..]),
        0,
    )
}

/// `nla_find` — returns absolute offset.
pub fn nla_find(buf: &[u8], head: usize, len: i64, attrtype: i64) -> Option<usize> {
    let mut rem = len;
    let mut pos = head;
    while nla_ok(buf, pos, rem) {
        if nla_type(buf, pos) as i64 == attrtype {
            return Some(pos);
        }
        let t = nla_align(nla_len_field(buf, pos) as usize);
        rem -= t as i64;
        pos += t;
    }
    None
}

/* ---------------- string / memory helpers ---------------- */

/// `xmemcmp` == the C harness's pinned `rustux_memcmp`: first
/// differing byte delta, 0 on equality.
fn xmemcmp(a: &[u8], b: &[u8], n: usize) -> i32 {
    for i in 0..n {
        if a[i] != b[i] {
            return a[i] as i32 - b[i] as i32;
        }
    }
    0
}

/// `nla_strscpy`
pub fn nla_strscpy(dst: &mut [u8], buf: &[u8], src: usize, dstsize: usize) -> i64 {
    let mut srclen = nla_len(buf, src) as usize;
    let data = src + NLA_HDRLEN;
    if dstsize == 0 || dstsize > u16::MAX as usize {
        return -E2BIG;
    }
    if srclen > 0 && buf[data + srclen - 1] == 0 {
        srclen -= 1;
    }
    let (len, ret) = if srclen >= dstsize {
        (dstsize - 1, -E2BIG)
    } else {
        (srclen, srclen as i64)
    };
    dst[..len].copy_from_slice(&buf[data..data + len]);
    for b in dst[len..dstsize].iter_mut() {
        *b = 0;
    }
    ret
}

/// `nla_strdup` — returns the allocated string bytes (NUL excluded
/// from content but present as terminator in C; harness hashes
/// strlen+content only).
pub fn nla_strdup(buf: &[u8], src: usize) -> Option<Vec<u8>> {
    let mut srclen = nla_len(buf, src) as usize;
    let data = src + NLA_HDRLEN;
    if srclen > 0 && buf[data + srclen - 1] == 0 {
        srclen -= 1;
    }
    let mut v = Vec::with_capacity(srclen + 1);
    v.extend_from_slice(&buf[data..data + srclen]);
    v.push(0);
    Some(v)
}

/// `nla_memcpy` — returns min(count, payload len); zero-pads dst.
pub fn nla_memcpy(dst: &mut [u8], buf: &[u8], src: usize, count: i32) -> i32 {
    let minlen = count.min(nla_len(buf, src) as i32);
    let n = minlen.max(0) as usize;
    let data = src + NLA_HDRLEN;
    dst[..n].copy_from_slice(&buf[data..data + n]);
    if count > minlen {
        for b in dst[n..count as usize].iter_mut() {
            *b = 0;
        }
    }
    minlen
}

/// `nla_memcmp` — `d = payload_len - size` (i32 wrap like C's
/// int<-size_t truncation; magnitudes here never reach 2^31) then
/// first-diff delta when equal.
pub fn nla_memcmp(buf: &[u8], src: usize, data: &[u8], size: usize) -> i32 {
    let d = nla_len(buf, src) as i64 - size as i64;
    let d = d as i32;
    if d == 0 {
        let off = src + NLA_HDRLEN;
        return xmemcmp(&buf[off..off + size], data, size);
    }
    d
}

/// `nla_strcmp` — `s` must be NUL-terminated (as in C).
pub fn nla_strcmp(buf: &[u8], src: usize, s: &[u8]) -> i32 {
    let len = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    let data = src + NLA_HDRLEN;
    let mut attrlen = nla_len(buf, src) as usize;
    while attrlen > 0 && buf[data + attrlen - 1] == 0 {
        attrlen -= 1;
    }
    let d = attrlen as i64 - len as i64;
    let d = d as i32;
    if d == 0 {
        return xmemcmp(&buf[data..data + len], &s[..len], len);
    }
    d
}
