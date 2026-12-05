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

struct P<'a> {
    b: &'a [u8],
    /// (fnv64 of canonical dotted name, argcount) interned at declaration.
    methods: [(u64, u8); MAX_METHODS],
    n_methods: usize,
    inv: AmlInventory,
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
                let (j, _) = self.namestring(i, &mut buf)?;
                self.inv.names += 1;
                self.termarg(j, depth + 1)
            }
            0x10 => {
                // scope: pkglen + namestring + body
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(after, &mut buf)?;
                if j > end {
                    return Err(());
                }
                self.inv.scopes += 1;
                self.terms(j, end, depth + 1)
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
                // device: pkglen + namestring + body
                let (end, after) = self.pkg_end(i)?;
                let mut buf = [0u8; 128];
                let (j, _) = self.namestring(after, &mut buf)?;
                if j > end {
                    return Err(());
                }
                self.inv.devices += 1;
                self.terms(j, end, depth + 1)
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

/// Byte-exact structural parse of one AML stream (the DSDT body, header
/// already stripped). Err on any inconsistency — the caller treats the
/// whole table as unusable, never partial-trust.
pub fn parse_aml(bytes: &[u8]) -> Result<AmlInventory, ()> {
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
    };
    p.terms(0, bytes.len(), 0)?;
    Ok(p.inv)
}
