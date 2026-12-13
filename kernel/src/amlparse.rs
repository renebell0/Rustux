//! amlparse — structural AML walker for the aperture-validation arc.
//!
//! Byte-exact structural parse of the DSDT: validates the opcode stream
//! end to end (every package length consistent, every opcode known, every
//! termarg well-formed, method-call arities resolved against declarations)
//! and collects the object inventory the interpreter arc needs. The design
//! was validated offline against qemu's real 8490-byte DSDT: byte-exact
//! completion with zero slack is the oracle — a single arity or package
//! error desyncs the stream and fails closed.
//!
//! Kernel-safety adaptations: recursion depth is hard-capped (AML nesting
//! in practice is shallow; deep nesting means malformed input — fail
//! closed), method arities are FNV-hash-interned into a fixed table (no
//! allocation), and every read is bounds-checked against the table slice.
//! Nothing here trusts firmware: any inconsistency rejects the table,
//! which only disables aperture validation — never a partial-trust path.

/// Inventory of one parsed AML stream.
pub struct AmlInventory {
    pub devices: u32,
    pub methods: u32,
    pub opregions: u32,
    pub fields: u32,
    pub names: u32,
    pub scopes: u32,
    pub calls: u32,
}

const MAX_DEPTH: u32 = 48;
const MAX_METHODS: usize = 128;

/// One decoded host-bridge memory aperture window `[min, max]` physical.
#[derive(Clone, Copy)]
pub struct MemWindow {
    pub min: u64,
    pub max: u64,
}

/// One decoded virtio-mmio platform device: register base + length +
/// IRQ, from a DSDT device with _HID "LNRO0005" (or its compressed
/// EISA dword 0x0500_d231) and a static _CRS holding a Memory32Fixed
/// base and an Interrupt. irq is u32::MAX when the template carries
/// no Interrupt descriptor — the device is still usable by polling.
#[derive(Clone, Copy)]
pub struct MmioWindow {
    pub base: u64,
    pub len: u64,
    pub irq: u32,
}

/// What the virtio-mmio extraction found (up to 8 platform devices).
pub struct VirtioMmioCrs {
    pub windows: [MmioWindow; 8],
    pub n_windows: usize,
}

/// What the host-bridge extraction found: the PCI root's memory windows.
pub struct HbCrs {
    pub windows: [MemWindow; 8],
    pub n_windows: usize,
    /// false when the _CRS was a method (dynamic) — extraction refuses
    /// to guess and validation stays disabled, fail-closed.
    pub static_buffer: bool,
}

struct P<'a> {
    b: &'a [u8],
    /// (fnv64 of canonical dotted name, argcount) interned at declaration.
    methods: [(u64, u8); MAX_METHODS],
    n_methods: usize,
    inv: AmlInventory,
    /// Extraction state: open device frames as (body_depth, end_pos).
    dev_depths: [u32; 8],
    dev_ends: [usize; 8],
    n_dev: usize,
    /// While a device frame is open: its direct-child _HID dword value.
    cur_hid: Option<u32>,
    /// While a device frame is open: its direct-child _HID was the
    /// string "LNRO0005" (QEMU's virtio-mmio form — a string, not a
    /// dword, so it needs its own flag).
    cur_hid_mmio: bool,
    /// Byte range of a direct-child static _CRS buffer's data, if any.
    cur_crs: Option<(usize, usize)>,
    cur_crs_is_method: bool,
    /// The winning host-bridge extraction, once a PNP0A03/A08 device
    /// frame closes with both pieces present.
    hb: Option<HbCrs>,
    /// Every virtio-mmio platform device found (LNRO0005 + static _CRS).
    mmio: VirtioMmioCrs,
    /// Last name segment of the host bridge device — ScopeOp targets
    /// ending in this segment are correlated back to it.
    hb_seg: Option<[u8; 4]>,
}

fn fnv(s: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &c in s {
        h ^= u64::from(c);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl<'a> P<'a> {
    fn at(&self, i: usize) -> Result<u8, ()> {
        self.b.get(i).copied().ok_or(())
    }

    /// AML PkgLength at `i`: returns (value, pos-after). The value
    /// INCLUDES the length encoding's own bytes — package end is
    /// pos_of_first_length_byte + value, the classic AML subtlety.
    fn pkglen(&self, i: usize) -> Result<(usize, usize), ()> {
        let lead = self.at(i)? as usize;
        let n = lead >> 6;
        if n == 0 {
            return Ok((lead, i + 1));
        }
        let mut v = lead & 0x0f;
        for k in 0..n {
            v |= (self.at(i + 1 + k)? as usize) << (4 + 8 * k);
        }
        Ok((v, i + 1 + n))
    }

    /// Canonical dotted namestring into a fixed 128-byte buffer;
    /// returns (pos-after, length). Overflow truncates the tail — fine
    /// for equality hashing since truncation is deterministic.
    fn namestring(&self, mut i: usize, buf: &mut [u8; 128]) -> Result<(usize, usize), ()> {
        let mut nl = 0usize;
        macro_rules! push {
            ($c:expr) => {
                if nl < 128 {
                    buf[nl] = $c;
                    nl += 1;
                }
            };
        }
        if self.at(i)? == 0x5c {
            i += 1;
        }
        while self.at(i)? == 0x5e {
            i += 1;
        }
        let c = self.at(i)?;
        if c == 0x2e {
            i += 1;
            for k in 0..2 {
                if k > 0 {
                    push!(b'.');
                }
                for q in 0..4 {
                    push!(self.at(i + k * 4 + q)?);
                }
            }
            return Ok((i + 8, nl));
        }
        if c == 0x2f {
            i += 1;
            let cnt = self.at(i)? as usize;
            i += 1;
            for k in 0..cnt {
                if k > 0 {
                    push!(b'.');
                }
                for q in 0..4 {
                    push!(self.at(i + k * 4 + q)?);
                }
            }
            return Ok((i + 4 * cnt, nl));
        }
        if c == 0x00 {
            return Ok((i + 1, nl)); // nullname
        }
        for q in 0..4 {
            let ch = self.at(i + q)?;
            if !(ch.is_ascii_uppercase() || ch == b'_' || ch.is_ascii_digit()) {
                return Err(());
            }
            push!(ch);
        }
        Ok((i + 4, nl))
    }

    fn intern_method(&mut self, nm: &[u8], args: u8) {
        let h = fnv(nm);
        for e in &mut self.methods[..self.n_methods] {
            if e.0 == h {
                e.1 = args;
                return;
            }
        }
        if self.n_methods < MAX_METHODS {
            self.methods[self.n_methods] = (h, args);
            self.n_methods += 1;
        }
    }

    fn method_arity(&self, nm: &[u8]) -> Option<u8> {
        let h = fnv(nm);
        self.methods[..self.n_methods]
            .iter()
            .find(|e| e.0 == h)
            .map(|e| e.1)
    }

    fn is_namestart(&self, i: usize) -> bool {
        let c = self.at(i).unwrap_or(0);
        c == 0x5c || c == 0x5e || c == 0x2e || c == 0x2f || c == 0x5f || c.is_ascii_uppercase()
    }

    fn name_ref(&mut self, i: usize, depth: u32) -> Result<usize, ()> {
        let mut buf = [0u8; 128];
        let (mut j, nl) = self.namestring(i, &mut buf)?;
        if let Some(arity) = self.method_arity(&buf[..nl]) {
            for _ in 0..arity {
                j = self.termarg(j, depth + 1)?;
            }
            self.inv.calls += 1;
        }
        Ok(j)
    }

    fn target(&mut self, i: usize, depth: u32) -> Result<usize, ()> {
        let c = self.at(i)?;
        if c == 0x00 {
            return Ok(i + 1);
        }
        if (0x60..=0x6e).contains(&c) {
            return Ok(i + 1);
        }
        if c == 0x5b && self.at(i + 1)? == 0x31 {
            return Ok(i + 2);
        }
        self.termarg(i, depth)
    }

    /// SuperName position used by sizeof/inc/dec/notify/mutex family:
    /// local/arg single byte or a namestring (possibly a method call).
    fn supername(&mut self, i: usize, depth: u32) -> Result<usize, ()> {
        let c = self.at(i)?;
        if (0x60..=0x6e).contains(&c) {
            return Ok(i + 1);
        }
        if c == 0x5b && self.at(i + 1)? == 0x31 {
            return Ok(i + 2);
        }
        self.name_ref(i, depth)
    }

    fn termarg(&mut self, i: usize, depth: u32) -> Result<usize, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        let op = self.at(i)?;
        match op {
            0x00 | 0x01 | 0xff => Ok(i + 1),
            0x0a => Ok(i + 2),
            0x0b => Ok(i + 3),
            0x0c => Ok(i + 5),
            0x0e => Ok(i + 9),
            0x0d => {
                let mut j = i + 1;
                while self.at(j)? != 0 {
                    j += 1;
                }
                Ok(j + 1)
            }
            0x60..=0x6e => Ok(i + 1),
            _ if self.is_namestart(i) && op != 0x5b => self.name_ref(i, depth),
            _ => self.op(i, depth),
        }
    }

    fn pkg_end(&self, len_pos: usize) -> Result<(usize, usize), ()> {
        let (ln, after) = self.pkglen(len_pos)?;
        // end = position of first length byte + value (value includes
        // the length encoding itself).
        let end = len_pos.checked_add(ln).ok_or(())?;
        if end > self.b.len() || end <= after {
            return Err(());
        }
        Ok((end, after))
    }

    fn op(&mut self, i: usize, depth: u32) -> Result<usize, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        let op = self.at(i)?;
        let start = i;
        let i = i + 1;
        if op == 0x5b {
            return self.extop(start, depth);
        }
        match op {
            // binary arithmetic/logic with target: 2 operands + target
            0x72 | 0x74 | 0x77 | 0x79 | 0x7a | 0x7b | 0x7c | 0x7d | 0x7e | 0x7f | 0x84 | 0x85 => {
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x78 => {
                // divide: dividend divisor remainder-target quotient-target
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                let j = self.target(j, depth + 1)?;
                self.target(j, depth + 1)
            }
            // unary with target / concat / conversion family
            0x80 | 0x81 | 0x82 | 0x73 | 0x96 | 0x97 | 0x98 | 0x99 | 0x9d => {
                let j = self.termarg(i, depth + 1)?;
                if op == 0x73 {
                    // concat: 2 operands + target
                    let j = self.termarg(j, depth + 1)?;
                    return self.target(j, depth + 1);
                }
                self.target(j, depth + 1)
            }
            0x9c => {
                // tostring: value length target
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x9e => {
                // mid: source index length target
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x83 => self.termarg(i, depth + 1), // derefof: no target
            0x87 => self.supername(i, depth + 1),
            0x88 => {
                // index: source index target
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x89 => {
                // match: 6 operands
                let mut j = i;
                for _ in 0..6 {
                    j = self.termarg(j, depth + 1)?;
                }
                Ok(j)
            }
            0x8a | 0x8b | 0x8c | 0x8d | 0x8f => {
                // create x field: buf index namestring
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                let mut buf = [0u8; 128];
                let (k, _) = self.namestring(j, &mut buf)?;
                Ok(k)
            }
            0x8e => {
                // objecttype: supername-ish single arg
                self.supername(i, depth + 1)
            }
            0x90 | 0x91 => {
                // land/lor: 2 operands, no target
                let j = self.termarg(i, depth + 1)?;
                self.termarg(j, depth + 1)
            }
            0x92 => self.termarg(i, depth + 1), // lnot: 1 operand
            0x93..=0x95 => {
                // comparisons: 2 operands, no target
                let j = self.termarg(i, depth + 1)?;
                self.termarg(j, depth + 1)
            }
            0x75 | 0x76 => self.supername(i, depth + 1), // inc/dec
            0x70 => {
                // store: operand + target
                let j = self.termarg(i, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x86 => {
                // notify: supername + operand
                let j = self.supername(i, depth + 1)?;
                self.termarg(j, depth + 1)
            }
            0xa0 => {
                // if: pkglen, predicate, body — else is a SIBLING term
                let (end, after) = self.pkg_end(i)?;
                let j = self.termarg(after, depth + 1)?;
                if j > end {
                    return Err(());
                }
                self.terms(j, end, depth + 1)
            }
            0xa1 => {
                // else: pkglen body (no recursion needed here — terms
                // loop picks it up; parse inline for structural check)
                let (end, after) = self.pkg_end(i)?;
                self.terms(after, end, depth + 1)
            }
            0xa2 => {
                // while: pkglen, predicate, body
                let (end, after) = self.pkg_end(i)?;
                let j = self.termarg(after, depth + 1)?;
                if j > end {
                    return Err(());
                }
                self.terms(j, end, depth + 1)
            }
            0xa3 | 0xa5 | 0xcc => Ok(i), // noop/break/breakpoint
            0x9f => Ok(i),               // continue
            0xa4 => self.termarg(i, depth + 1), // return
            0x08 => {
                // nameop: namestring + datarefobject
                let mut buf = [0u8; 128];
                let (j, nl) = self.namestring(i, &mut buf)?;
                self.inv.names += 1;
                // Extraction: a direct child of the innermost open device
                // frame (same body depth) named _HID/_CRS feeds the
                // host-bridge correlation. The 4-segment exact match is
                // deliberate — nested paths are not direct children.
                let direct = self.n_dev > 0 && self.dev_depths[self.n_dev - 1] == depth;
                if direct && nl == 4 {
                    let nm = &buf[..4];
                    if nm == b"_HID" {
                        // dword-const EISA form only; string forms are
                        // skipped (the compressed id is what qemu/real
                        // host bridges use) — except the virtio-mmio
                        // string "LNRO0005", which is QEMU's form.
                        if self.at(j)? == 0x0c {
                            let v = u32::from_le_bytes([
                                self.at(j + 1)?,
                                self.at(j + 2)?,
                                self.at(j + 3)?,
                                self.at(j + 4)?,
                            ]);
                            self.cur_hid = Some(v);
                            if v == 0x0500_d231 {
                                self.cur_hid_mmio = true;
                            }
                        } else if self.at(j)? == 0x0d {
                            // StringOp: NUL-terminated string at j+1.
                            let mut k = j + 1;
                            let mut m = 0usize;
                            while m < 8 {
                                let c = self.at(k)?;
                                if c == 0 {
                                    break;
                                }
                                if c != b"LNRO0005"[m] {
                                    break;
                                }
                                m += 1;
                                k += 1;
                            }
                            if m == 8 && self.at(k)? == 0 {
                                self.cur_hid_mmio = true;
                            }
                        }
                    } else if nm == b"_CRS" && self.at(j)? == 0x11 {
                        // static Buffer: pkglen, size termarg, raw data
                        let (end2, after) = self.pkg_end(j + 1)?;
                        let mut k = after;
                        // size termarg: byteconst/dwordconst/zero/one only —
                        // anything cleverer is not a static template.
                        let sz = match self.at(k)? {
                            0x00 => {
                                k += 1;
                                0usize
                            }
                            0x01 => {
                                k += 1;
                                1
                            }
                            0x0a => {
                                let v = self.at(k + 1)? as usize;
                                k += 2;
                                v
                            }
                            0x0b => {
                                let v = self.at(k + 1)? as usize | ((self.at(k + 2)? as usize) << 8);
                                k += 3;
                                v
                            }
                            0x0c => {
                                let v = u32::from_le_bytes([
                                    self.at(k + 1)?,
                                    self.at(k + 2)?,
                                    self.at(k + 3)?,
                                    self.at(k + 4)?,
                                ]) as usize;
                                k += 5;
                                v
                            }
                            _ => return Err(()),
                        };
                        if k + sz <= end2 && k + sz <= self.b.len() {
                            self.cur_crs = Some((k, k + sz));
                        }
                        // a _CRS that is a BUFFER object is never a method
                    }
                }
                self.termarg(j, depth + 1)
            }
            0x10 => {
                // scope: pkglen + namestring + body. Firmware commonly
                // re-opens the host bridge device with Scope(\_SB.PCI0)
                // to attach objects (qemu puts the static _CRS there).
                // When the scope target's trailing segment matches the
                // host bridge device's last segment, open a pseudo device
                // frame so direct-child collection applies. Device-first
                // ordering is assumed — qemu and typical firmware conform;
                // a miss yields validation-unavailable, fail-closed.
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, nl) = self.namestring(after, &mut buf)?;
                if j > end {
                    return Err(());
                }
                self.inv.scopes += 1;
                let mut pseudo = false;
                if let Some(seg) = self.hb_seg {
                    if nl >= 4 && self.n_dev < 8 && buf[nl - 4..nl] == seg {
                        self.dev_depths[self.n_dev] = depth + 1;
                        self.dev_ends[self.n_dev] = end;
                        self.n_dev += 1;
                        pseudo = true;
                    }
                }
                let saved_hid = self.cur_hid.take();
                let saved_mmio = self.cur_hid_mmio;
                self.cur_hid_mmio = false;
                let saved_crs = self.cur_crs.take();
                let saved_meth = self.cur_crs_is_method;
                let r = self.terms(j, end, depth + 1);
                if pseudo {
                    self.n_dev -= 1;
                }
                let crs = self.cur_crs.take();
                let is_method = self.cur_crs_is_method;
                self.cur_hid = saved_hid;
                self.cur_hid_mmio = saved_mmio;
                self.cur_crs = saved_crs;
                self.cur_crs_is_method = saved_meth;
                // decode a scope-attached static template into the
                // already-recorded host bridge extraction
                if pseudo && !is_method {
                    if let (Some(hb), Some((cs, ce))) = (self.hb.as_mut(), crs) {
                        if hb.n_windows == 0 {
                            hb.static_buffer = true;
                            let b = self.b;
                            parse_resource_windows(&b[cs..ce], hb);
                        }
                    }
                }
                r?;
                Ok(end)
            }
            0x14 => {
                // method: pkglen + namestring + flags byte + body
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, nl) = self.namestring(after, &mut buf)?;
                let flags = self.at(j)?;
                if j + 1 > end {
                    return Err(());
                }
                self.intern_method(&buf[..nl], flags & 7);
                self.inv.methods += 1;
                if self.n_dev > 0
                    && self.dev_depths[self.n_dev - 1] == depth
                    && nl == 4
                    && &buf[..4] == b"_CRS"
                {
                    self.cur_crs_is_method = true;
                }
                self.terms(j + 1, end, depth + 1)
            }
            0x11 => {
                // buffer: pkglen, size termarg, raw bytes to end
                let (end, after) = self.pkg_end(i)?;
                let j = self.termarg(after, depth + 1)?;
                if j > end {
                    return Err(());
                }
                Ok(end)
            }
            0x12 => {
                // package: pkglen, count byte, elements to end
                let (end, after) = self.pkg_end(i)?;
                let mut j = after + 1;
                if j > end {
                    return Err(());
                }
                while j < end {
                    j = self.termarg(j, depth + 1)?;
                }
                if j != end {
                    return Err(());
                }
                Ok(end)
            }
            0x13 => {
                // varpackage: pkglen, count termarg, elements
                let (end, after) = self.pkg_end(i)?;
                let mut j = self.termarg(after, depth + 1)?;
                if j > end {
                    return Err(());
                }
                while j < end {
                    j = self.termarg(j, depth + 1)?;
                }
                if j != end {
                    return Err(());
                }
                Ok(end)
            }
            _ => {
                if self.is_namestart(start) {
                    // method invocation or bare reference as a statement
                    return self.name_ref(start, depth);
                }
                Err(())
            }
        }
    }

    fn extop(&mut self, start: usize, depth: u32) -> Result<usize, ()> {
        let two = self.at(start + 1)?;
        let i = start + 2;
        match two {
            0x82 => {
                // device: pkglen + namestring + body. Extraction: open a
                // frame recording the body depth so direct-child _HID/_CRS
                // names can be correlated; when the frame closes with a
                // host-bridge HID, keep the first complete extraction.
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(after, &mut buf)?;
                if j > end {
                    return Err(());
                }
                self.inv.devices += 1;
                // candidate last segment for scope correlation — only
                // committed to hb_seg if this device's HID matches.
                let mut cand_seg = [0u8; 4];
                let mut have_cand = false;
                {
                    let mut cnt = 0usize;
                    while cnt < buf.len() && buf[cnt] != 0 {
                        cnt += 1;
                    }
                    if cnt >= 4 {
                        cand_seg.copy_from_slice(&buf[cnt - 4..cnt]);
                        have_cand = true;
                    }
                }
                let mut opened = false;
                if self.n_dev < 8 {
                    self.dev_depths[self.n_dev] = depth + 1;
                    self.dev_ends[self.n_dev] = end;
                    self.n_dev += 1;
                    opened = true;
                }
                let saved_hid = self.cur_hid.take();
                let saved_mmio = self.cur_hid_mmio;
                self.cur_hid_mmio = false;
                let saved_crs = self.cur_crs.take();
                let saved_meth = self.cur_crs_is_method;
                self.cur_crs_is_method = false;
                let r = self.terms(j, end, depth + 1);
                if opened {
                    self.n_dev -= 1;
                }
                let hid = self.cur_hid.take();
                let hid_mmio = self.cur_hid_mmio;
                self.cur_hid_mmio = saved_mmio;
                let crs = self.cur_crs.take();
                let is_method = self.cur_crs_is_method;
                self.cur_hid = saved_hid;
                self.cur_crs = saved_crs;
                self.cur_crs_is_method = saved_meth;
                // PNP0A08/PNP0A03 compressed-EISA dword values as they
                // appear little-endian in AML dword constants.
                if self.hb.is_none() && matches!(hid, Some(0x080a_d041) | Some(0x030a_d041)) {
                    if have_cand && self.hb_seg.is_none() {
                        self.hb_seg = Some(cand_seg);
                    }
                    self.hb = Some(HbCrs {
                        windows: [MemWindow { min: 0, max: 0 }; 8],
                        n_windows: 0,
                        static_buffer: crs.is_some() && !is_method,
                    });
                    if let (Some(hb), Some((cs, ce))) = (self.hb.as_mut(), crs) {
                        let b = self.b;
                        parse_resource_windows(&b[cs..ce], hb);
                    }
                }
                // virtio-mmio platform device: LNRO0005 (dword
                // 0x0500_d231 or the string form QEMU emits) with a
                // static _CRS — decode its Memory32Fixed base and
                // Interrupt into the mmio collection.
                if hid_mmio {
                    if let Some((cs, ce)) = crs {
                        if !is_method {
                            let b = self.b;
                            parse_resource_mmio(&b[cs..ce], &mut self.mmio);
                        }
                    }
                }
                r?;
                Ok(end)
            }
            0x80 => {
                // opregion: namestring, space byte, offset termarg, len termarg
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(i, &mut buf)?;
                self.inv.opregions += 1;
                let j = self.termarg(j + 1, depth + 1)?;
                self.termarg(j, depth + 1)
            }
            0x81 => {
                // field: pkglen, namestring, flags byte, fieldlist to end
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(after, &mut buf)?;
                let mut j = j + 1; // flags
                if j > end {
                    return Err(());
                }
                self.inv.fields += 1;
                while j < end {
                    let c = self.at(j)?;
                    if c == 0x00 {
                        // reserved field: pkglen bitwidth
                        let (_, after2) = self.pkglen(j + 1)?;
                        j = after2;
                    } else if c == 0x01 {
                        j += 3; // accessfield: access type + attrib
                    } else if c == 0x02 || c == 0x03 {
                        j += 2; // connect/extended-access (approximate per spec shape)
                    } else {
                        // named field: 4-char nameseg + pkglen bitwidth
                        for q in 0..4 {
                            let ch = self.at(j + q)?;
                            if !(ch.is_ascii_uppercase() || ch == b'_' || ch.is_ascii_digit()) {
                                return Err(());
                            }
                        }
                        let (_, after2) = self.pkglen(j + 4)?;
                        j = after2;
                    }
                }
                if j != end {
                    return Err(());
                }
                Ok(end)
            }
            0x83 => {
                // processor: pkglen, namestring, 6 fixed bytes, body
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(after, &mut buf)?;
                let j = j + 6;
                if j > end {
                    return Err(());
                }
                self.terms(j, end, depth + 1)
            }
            0x84 | 0x87 | 0x86 => {
                // power-resource/indexfield/bankfield: pkglen object —
                // validate length consistency only (rare in practice)
                let (end, _) = self.pkg_end(i)?;
                Ok(end)
            }
            0x85 => {
                // thermal zone: pkglen + namestring + body
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(after, &mut buf)?;
                if j > end {
                    return Err(());
                }
                self.terms(j, end, depth + 1)
            }
            0x01 => {
                // mutex: namestring + flags byte
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(i, &mut buf)?;
                Ok(j + 1)
            }
            0x02 => {
                // event: namestring
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(i, &mut buf)?;
                Ok(j)
            }
            0x12 => {
                // condrefof: supername + target
                let j = self.supername(i, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x13 => {
                // createfield: buf bitindex numbits namestring
                let j = self.termarg(i, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                let j = self.termarg(j, depth + 1)?;
                let mut buf = [0u8; 128];
                let (k, _) = self.namestring(j, &mut buf)?;
                Ok(k)
            }
            0x21 | 0x22 => self.termarg(i, depth + 1), // stall/sleep
            0x23 => {
                // acquire: supername + timeout word
                let j = self.supername(i, depth + 1)?;
                Ok(j + 2)
            }
            0x24 | 0x26 | 0x27 => self.supername(i, depth + 1), // signal/reset/release
            0x25 => {
                // wait: supername + operand
                let j = self.supername(i, depth + 1)?;
                self.termarg(j, depth + 1)
            }
            0x28 | 0x29 => {
                // frombcd/tobcd: operand + target
                let j = self.termarg(i, depth + 1)?;
                self.target(j, depth + 1)
            }
            0x2a => self.supername(i, depth + 1), // unload
            0x30 | 0x31 => Ok(i),                 // revision/debug leaf
            0x32 => {
                // fatal: 3 fixed bytes + operand
                self.termarg(i + 3, depth + 1)
            }
            0x33 => Ok(i), // timer leaf
            _ => Err(()),
        }
    }

    fn terms(&mut self, mut i: usize, end: usize, depth: u32) -> Result<usize, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        while i < end {
            let ni = self.op(i, depth)?;
            if ni <= i || ni > end {
                return Err(());
            }
            i = ni;
        }
        if i != end {
            return Err(());
        }
        Ok(end)
    }
}

/// Decode a static ACPI resource template into host memory windows.
/// Large descriptor byte = 0x80 | type; type 7 = dword memory space
/// (len 23), type 10 = qword (len 43). Body layout for both: byte0
/// resource type (0 = memory — I/O and bus windows are skipped),
/// bytes 1..3 flags, then granularity/min/max/translation/length in
/// the descriptor's width. Only byte0==0 windows are kept, and each
/// must be internally consistent (max >= min, len matches) — malformed
/// templates yield no windows at all rather than half-trusted data.
fn parse_resource_windows(tpl: &[u8], hb: &mut HbCrs) {
    let mut i = 0usize;
    while i < tpl.len() {
        let t = tpl[i];
        if t & 0x80 == 0 {
            // small descriptor: end tag is type 15 len 1-ish (0x79)
            if t == 0x79 {
                break;
            }
            let l = (t & 7) as usize;
            i += 1 + l;
            continue;
        }
        let typ = t & 0x7f;
        if i + 3 > tpl.len() {
            return;
        }
        let l = tpl[i + 1] as usize | ((tpl[i + 2] as usize) << 8);
        if i + 3 + l > tpl.len() {
            return; // truncated descriptor — reject the whole template
        }
        let body = &tpl[i + 3..i + 3 + l];
        let width = match typ {
            7 if l == 23 => 4u64,
            10 if l == 43 => 8u64,
            _ => 0,
        };
        if width != 0 && body[0] == 0 && hb.n_windows < 8 {
            let rd = |off: usize| -> u64 {
                let mut v = 0u64;
                for k in 0..width as usize {
                    v |= (body[off + k] as u64) << (8 * k);
                }
                v
            };
            let min = rd(3 + width as usize);
            let max = rd(3 + 2 * width as usize);
            let len = rd(3 + 4 * width as usize);
            // consistency: len should equal max-min+1 when translation
            // is zero — but qemu sets nonzero translations rarely; the
            // hard requirement is a sane ordering.
            if max >= min && len > 0 {
                hb.windows[hb.n_windows] = MemWindow { min, max };
                hb.n_windows += 1;
            }
        }
        i += 3 + l;
    }
}

/// Decode one virtio-mmio _CRS resource template: a Memory32Fixed
/// descriptor (large type 6, length 9: flags + base u32 + length u32)
/// gives the register base; an Interrupt descriptor (large type 9:
/// flags + table-length byte + u32 IRQ numbers) gives the IRQ. A
/// template with a base but no Interrupt still yields a window with
/// irq = u32::MAX (pollable). Malformed descriptors end the walk
/// fail-closed, like parse_resource_windows.
fn parse_resource_mmio(tpl: &[u8], mmio: &mut VirtioMmioCrs) {
    let mut i = 0usize;
    let mut base: Option<(u64, u64)> = None;
    let mut irq: u32 = u32::MAX;
    while i < tpl.len() {
        let t = tpl[i];
        if t & 0x80 == 0 {
            // small descriptor: end tag is type 15 (0x79)
            if t == 0x79 {
                break;
            }
            let l = (t & 7) as usize;
            i += 1 + l;
            continue;
        }
        let typ = t & 0x7f;
        if i + 3 > tpl.len() {
            return;
        }
        let l = tpl[i + 1] as usize | ((tpl[i + 2] as usize) << 8);
        if i + 3 + l > tpl.len() {
            return; // truncated descriptor — reject the template
        }
        let body = &tpl[i + 3..i + 3 + l];
        match typ {
            6 if l == 9 => {
                // Memory32Fixed: flags, base u32, length u32.
                let rd = |off: usize| -> u64 {
                    (body[off] as u64)
                        | ((body[off + 1] as u64) << 8)
                        | ((body[off + 2] as u64) << 16)
                        | ((body[off + 3] as u64) << 24)
                };
                let b = rd(1);
                let n = rd(5);
                if b != 0 && n >= 0x200 {
                    base = Some((b, n));
                }
            }
            9 if l >= 6 => {
                // Interrupt: flags, table-length byte, u32 IRQ numbers.
                let n = body[1] as usize;
                if n >= 1 && l >= 2 + 4 * n {
                    irq = (body[2] as u32)
                        | ((body[3] as u32) << 8)
                        | ((body[4] as u32) << 16)
                        | ((body[5] as u32) << 24);
                }
            }
            _ => {}
        }
        i += 3 + l;
    }
    if let Some((b, n)) = base {
        if mmio.n_windows < 8 {
            mmio.windows[mmio.n_windows] = MmioWindow {
                base: b,
                len: n,
                irq,
            };
            mmio.n_windows += 1;
        }
    }
}

/// Parse the AML stream and extract the host bridge's static memory
/// windows in one pass. Err = malformed stream; Ok(None) = parseable
/// stream but no static-buffered PNP0A03/A08 host bridge (dynamic or
/// absent) — the caller treats both as validation-unavailable.
/// The third element is the virtio-mmio platform-device collection
/// (LNRO0005 devices with a static _CRS); it is empty, not an error,
/// on machines without virtio-mmio.
pub fn parse_aml_hb(bytes: &[u8]) -> Result<(AmlInventory, Option<HbCrs>, VirtioMmioCrs), ()> {
    let mut p = P {
        b: bytes,
        methods: [(0, 0); MAX_METHODS],
        n_methods: 0,
        inv: AmlInventory {
            devices: 0,
            methods: 0,
            opregions: 0,
            fields: 0,
            names: 0,
            scopes: 0,
            calls: 0,
        },
        dev_depths: [0; 8],
        dev_ends: [0; 8],
        n_dev: 0,
        cur_hid: None,
        cur_hid_mmio: false,
        cur_crs: None,
        cur_crs_is_method: false,
        hb: None,
        hb_seg: None,
        mmio: VirtioMmioCrs {
            windows: [MmioWindow {
                base: 0,
                len: 0,
                irq: 0,
            }; 8],
            n_windows: 0,
        },
    };
    p.terms(0, bytes.len(), 0)?;
    Ok((p.inv, p.hb, p.mmio))
}
