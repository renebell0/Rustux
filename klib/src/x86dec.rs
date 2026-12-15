// SPDX-License-Identifier: GPL-2.0-only OR Apache-2.0
//! `x86dec` — deterministic x86-64 instruction decoder and static patch
//! verifier for Ring 0 Surgeon (`docs/ring0-surgeon.md`).
//!
//! Written from the Intel 64 / AMD64 architectural encoding rules
//! (64-bit mode: legacy prefixes, REX, 2/3-byte VEX, 4-byte EVEX,
//! 1/2/3-byte opcodes, ModR/M + SIB + displacement + immediates, and
//! the 15-byte architectural instruction-length cap). Contains zero
//! `unsafe` code (`klib` enforces `#![forbid(unsafe_code)]`).

/// Architectural maximum length of any valid x86-64 instruction.
pub const MAX_INSN_LEN: usize = 15;

/// Broad safety class of a decoded 64-bit instruction for fault
/// recovery and live-patch policy decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsnClass {
    /// Architectural no-op (`90`, `66 90`, `0F 1F /0`).
    Nop,
    /// Explicit software trap (`UD2`/`UD1`/`UD0`, `INT3`, `INT n`, `INT1`).
    Trap,
    /// Control-flow transfer (`JMP`, `Jcc`, `CALL`, `RET*`, `LOOP*`, `XBEGIN`).
    Branch,
    /// Stack-pointer / frame-mutating instruction (`PUSH*`, `POP*`, `ENTER`, `LEAVE`).
    Stack,
    /// System / privileged instruction (`CLI`, `STI`, `HLT`, `IRET*`,
    /// `SYSCALL`, `SYSRET`, `WRMSR`, `RDMSR`, `IN`/`OUT`, `SWAPGS`, descriptor/CR/DR ops).
    Privileged,
    /// Ordinary ALU, move, load/store, FPU, or SIMD instruction.
    General,
}

/// Decoded x86-64 instruction metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedInsn {
    /// Total encoded length in bytes (`1..=MAX_INSN_LEN`).
    pub len: u8,
    /// Safety classification for recovery policy.
    pub class: InsnClass,
    /// `0xF0` LOCK prefix present.
    pub has_lock: bool,
    /// Uses `[RIP + disp32]` (`mod == 0, rm == 5`) addressing.
    pub rip_relative: bool,
    /// Decoded opcode byte (low opcode byte after escape bytes).
    pub opcode: u8,
}

impl DecodedInsn {
    #[inline]
    pub const fn len_usize(&self) -> usize {
        self.len as usize
    }
}

/// Reasons decoding a byte stream as a 64-bit x86 instruction can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Slice ended before the instruction was complete.
    Truncated,
    /// Instruction exceeds the 15-byte x86-64 architectural limit (`#GP`).
    TooLong,
    /// Opcode or prefix combination is `#UD` in 64-bit mode.
    InvalidOpcode,
}

/// Reasons `verify_patch` rejects a proposed replacement byte sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchError {
    /// Replacement byte count does not exactly match `orig.len`.
    LengthMismatch,
    /// Faulting instruction alters control flow, stack framing, locks,
    /// or system state and must never be patched over in place.
    UnsafeTarget,
    /// Replacement bytes fail x86-64 decoding or split across the boundary.
    InvalidPatchEncoding,
    /// Replacement contains an instruction outside the safe recovery whitelist.
    DisallowedPatchInsn,
}

#[derive(Clone, Copy)]
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn next(&mut self) -> Result<u8, DecodeError> {
        if self.pos >= MAX_INSN_LEN {
            return Err(DecodeError::TooLong);
        }
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(DecodeError::Truncated);
        };
        self.pos += 1;
        Ok(b)
    }

    fn advance(&mut self, n: usize) -> Result<(), DecodeError> {
        if n == 0 {
            return Ok(());
        }
        let Some(end) = self.pos.checked_add(n) else {
            return Err(DecodeError::TooLong);
        };
        if end > MAX_INSN_LEN {
            // Report Truncated first if the caller handed us a short slice
            // that didn't even reach `end`, matching hardware fetch order
            // only up to 15B; past 15B hardware faults #GP regardless.
            if self.bytes.len() < end && self.bytes.len() < MAX_INSN_LEN {
                return Err(DecodeError::Truncated);
            }
            return Err(DecodeError::TooLong);
        }
        if self.bytes.len() < end {
            return Err(DecodeError::Truncated);
        }
        self.pos = end;
        Ok(())
    }
}

/// Consume ModR/M + optional SIB + displacement (32/64-bit addressing).
/// Returns `(modrm, rip_relative)`.
fn consume_modrm(cur: &mut Cursor<'_>) -> Result<(u8, bool), DecodeError> {
    let modrm = cur.next()?;
    let mod_bits = modrm >> 6;
    let rm = modrm & 7;
    if mod_bits == 3 {
        return Ok((modrm, false));
    }
    let mut base_is_5 = false;
    if rm == 4 {
        let sib = cur.next()?;
        base_is_5 = (sib & 7) == 5;
    }
    let mut rip_rel = false;
    let disp = match mod_bits {
        0 => {
            if rm == 5 {
                rip_rel = true;
                4
            } else if rm == 4 && base_is_5 {
                4
            } else {
                0
            }
        }
        1 => 1,
        2 => 4,
        _ => 0,
    };
    cur.advance(disp)?;
    Ok((modrm, rip_rel))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Map {
    One,
    Two0F,
    Three38,
    Three3A,
}

/// Decode a single 64-bit mode x86-64 instruction at the start of `bytes`.
pub fn decode(bytes: &[u8]) -> Result<DecodedInsn, DecodeError> {
    let mut cur = Cursor::new(bytes);

    let mut has_66 = false;
    let mut has_67 = false;
    let mut has_lock = false;
    let mut has_f2 = false;
    let mut has_f3 = false;
    let mut any_legacy_simd_or_lock = false;
    let mut rex: Option<u8> = None;

    // Prefix scan: legacy prefixes may appear in any order up to the
    // 15-byte cap; REX (0x40..=0x4F) only takes effect when it
    // immediately precedes the opcode / escape byte.
    let first = loop {
        let b = cur.next()?;
        match b {
            0x66 => {
                has_66 = true;
                any_legacy_simd_or_lock = true;
                rex = None;
            }
            0x67 => {
                has_67 = true;
                rex = None;
            }
            0xF0 => {
                has_lock = true;
                any_legacy_simd_or_lock = true;
                rex = None;
            }
            0xF2 => {
                has_f2 = true;
                any_legacy_simd_or_lock = true;
                rex = None;
            }
            0xF3 => {
                has_f3 = true;
                any_legacy_simd_or_lock = true;
                rex = None;
            }
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => {
                rex = None;
            }
            0x40..=0x4F => {
                rex = Some(b);
            }
            _ => break b,
        }
    };

    // VEX (0xC5 2-byte, 0xC4 3-byte) and EVEX (0x62 4-byte) are valid
    // in 64-bit mode iff not preceded by REX, 66, F2, F3, or LOCK.
    let (map, op, rex_w, rex_b) = match first {
        0xC5 => {
            if rex.is_some() || any_legacy_simd_or_lock {
                return Err(DecodeError::InvalidOpcode);
            }
            let v1 = cur.next()?;
            let op = cur.next()?;
            (Map::Two0F, op, false, (v1 & 0x80) == 0)
        }
        0xC4 => {
            if rex.is_some() || any_legacy_simd_or_lock {
                return Err(DecodeError::InvalidOpcode);
            }
            let v1 = cur.next()?;
            let v2 = cur.next()?;
            let op = cur.next()?;
            let m = match v1 & 0x1F {
                1 => Map::Two0F,
                2 => Map::Three38,
                3 => Map::Three3A,
                _ => return Err(DecodeError::InvalidOpcode),
            };
            (m, op, (v2 & 0x80) != 0, (v1 & 0x20) == 0)
        }
        0x62 => {
            if rex.is_some() || any_legacy_simd_or_lock {
                return Err(DecodeError::InvalidOpcode);
            }
            let p0 = cur.next()?;
            let p1 = cur.next()?;
            let _p2 = cur.next()?;
            if (p0 & 0x0C) != 0 || (p1 & 0x04) == 0 {
                // EVEX P0[3:2] must be 00 in map 1..3; P1[2] must be 1.
                if (p0 & 0x07) == 0 || (p0 & 0x07) > 3 || (p1 & 0x04) == 0 {
                    return Err(DecodeError::InvalidOpcode);
                }
            }
            let op = cur.next()?;
            let m = match p0 & 0x07 {
                1 => Map::Two0F,
                2 => Map::Three38,
                3 => Map::Three3A,
                _ => return Err(DecodeError::InvalidOpcode),
            };
            (m, op, (p1 & 0x80) != 0, (p0 & 0x20) == 0)
        }
        0x0F => {
            let b2 = cur.next()?;
            let rw = rex.is_some_and(|r| r & 0x08 != 0);
            let rb = rex.is_some_and(|r| r & 0x01 != 0);
            match b2 {
                0x38 => (Map::Three38, cur.next()?, rw, rb),
                0x3A => (Map::Three3A, cur.next()?, rw, rb),
                _ => (Map::Two0F, b2, rw, rb),
            }
        }
        _ => {
            let rw = rex.is_some_and(|r| r & 0x08 != 0);
            let rb = rex.is_some_and(|r| r & 0x01 != 0);
            (Map::One, first, rw, rb)
        }
    };

    let imm_v = if has_66 && !rex_w { 2usize } else { 4usize };
    let mut rip_relative = false;
    let class: InsnClass;

    match map {
        Map::One => match op {
            // Invalid (#UD) 1-byte opcodes in 64-bit mode.
            0x06 | 0x07 | 0x0E | 0x16 | 0x17 | 0x1E | 0x1F | 0x27 | 0x2F | 0x37 | 0x3F
            | 0x60 | 0x61 | 0x82 | 0x9A | 0xCE | 0xD4 | 0xD5 | 0xD6 | 0xEA => {
                return Err(DecodeError::InvalidOpcode);
            }

            // Standard ALU rows (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP).
            0x00..=0x03
            | 0x08..=0x0B
            | 0x10..=0x13
            | 0x18..=0x1B
            | 0x20..=0x23
            | 0x28..=0x2B
            | 0x30..=0x33
            | 0x38..=0x3B => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::General;
            }
            0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C => {
                cur.advance(1)?;
                class = InsnClass::General;
            }
            0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => {
                cur.advance(imm_v)?;
                class = InsnClass::General;
            }

            // PUSH / POP general-purpose register.
            0x50..=0x5F => {
                class = InsnClass::Stack;
            }

            // MOVSXD r64, r/m32.
            0x63 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::General;
            }

            // PUSH imm16/32, PUSH imm8.
            0x68 => {
                cur.advance(imm_v)?;
                class = InsnClass::Stack;
            }
            0x6A => {
                cur.advance(1)?;
                class = InsnClass::Stack;
            }

            // IMUL r, r/m, imm16/32 | imm8.
            0x69 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                cur.advance(imm_v)?;
                class = InsnClass::General;
            }
            0x6B => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                cur.advance(1)?;
                class = InsnClass::General;
            }

            // INS / OUTS string port I/O.
            0x6C..=0x6F => {
                class = InsnClass::Privileged;
            }

            // Short Jcc rel8.
            0x70..=0x7F => {
                cur.advance(1)?;
                class = InsnClass::Branch;
            }

            // Immediate Grp1 (80, 81, 83).
            0x80 | 0x83 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                cur.advance(1)?;
                class = InsnClass::General;
            }
            0x81 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                cur.advance(imm_v)?;
                class = InsnClass::General;
            }

            // TEST / XCHG / MOV / LEA.
            0x84..=0x8B => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::General;
            }
            0x8C | 0x8E => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = if op == 0x8E {
                    InsnClass::Privileged
                } else {
                    InsnClass::General
                };
            }
            0x8D => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                if (modrm >> 6) == 3 {
                    return Err(DecodeError::InvalidOpcode);
                }
                rip_relative = rr;
                class = InsnClass::General;
            }

            // Grp1A POP r/m64 (`reg == 0`).
            0x8F => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                if ((modrm >> 3) & 7) != 0 {
                    return Err(DecodeError::InvalidOpcode);
                }
                rip_relative = rr;
                class = InsnClass::Stack;
            }

            // NOP / PAUSE / XCHG rAX, r.
            0x90 => {
                class = if !rex_b && !has_f2 {
                    InsnClass::Nop
                } else {
                    InsnClass::General
                };
            }
            0x91..=0x97 => {
                class = InsnClass::General;
            }

            // Sign-extend, FWAIT, SAHF/LAHF.
            0x98 | 0x99 | 0x9B | 0x9E | 0x9F => {
                class = InsnClass::General;
            }
            // PUSHFQ / POPFQ.
            0x9C | 0x9D => {
                class = InsnClass::Stack;
            }

            // MOV AL/rAX <-> moffs64 (moffs32 under 0x67).
            0xA0..=0xA3 => {
                cur.advance(if has_67 { 4 } else { 8 })?;
                class = InsnClass::General;
            }

            // MOVS / CMPS / STOS / LODS / SCAS.
            0xA4..=0xA7 | 0xAA..=0xAF => {
                class = InsnClass::General;
            }

            // TEST AL, imm8 | TEST rAX, imm16/32.
            0xA8 => {
                cur.advance(1)?;
                class = InsnClass::General;
            }
            0xA9 => {
                cur.advance(imm_v)?;
                class = InsnClass::General;
            }

            // MOV r8, imm8.
            0xB0..=0xB7 => {
                cur.advance(1)?;
                class = InsnClass::General;
            }
            // MOV r16/32/64, imm16/32/64 (imm64 when REX.W is set!).
            0xB8..=0xBF => {
                let imm = if rex_w {
                    8
                } else if has_66 {
                    2
                } else {
                    4
                };
                cur.advance(imm)?;
                class = InsnClass::General;
            }

            // Shift Grp2 by imm8 / 1 / CL.
            0xC0 | 0xC1 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                cur.advance(1)?;
                class = InsnClass::General;
            }
            0xD0..=0xD3 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::General;
            }

            // RET / RETF.
            0xC2 | 0xCA => {
                cur.advance(2)?;
                class = InsnClass::Branch;
            }
            0xC3 | 0xCB => {
                class = InsnClass::Branch;
            }

            // Grp11 MOV r/m, imm (and XABORT / XBEGIN when modrm == 0xF8).
            0xC6 => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                let reg = (modrm >> 3) & 7;
                if reg != 0 && modrm != 0xF8 {
                    return Err(DecodeError::InvalidOpcode);
                }
                rip_relative = rr;
                cur.advance(1)?;
                class = if modrm == 0xF8 {
                    InsnClass::Branch
                } else {
                    InsnClass::General
                };
            }
            0xC7 => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                let reg = (modrm >> 3) & 7;
                if reg != 0 && modrm != 0xF8 {
                    return Err(DecodeError::InvalidOpcode);
                }
                rip_relative = rr;
                cur.advance(imm_v)?;
                class = if modrm == 0xF8 {
                    InsnClass::Branch
                } else {
                    InsnClass::General
                };
            }

            // ENTER imm16, imm8 / LEAVE.
            0xC8 => {
                cur.advance(3)?;
                class = InsnClass::Stack;
            }
            0xC9 => {
                class = InsnClass::Stack;
            }

            // INT3, INT imm8, IRET*, INT1.
            0xCC | 0xF1 => {
                class = InsnClass::Trap;
            }
            0xCD => {
                cur.advance(1)?;
                class = InsnClass::Trap;
            }
            0xCF => {
                class = InsnClass::Privileged;
            }

            // XLATB.
            0xD7 => {
                class = InsnClass::General;
            }

            // x87 FPU escape opcodes.
            0xD8..=0xDF => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::General;
            }

            // LOOPNE / LOOPE / LOOP / JrCXZ rel8, JMP rel8.
            0xE0..=0xE3 | 0xEB => {
                cur.advance(1)?;
                class = InsnClass::Branch;
            }

            // Port I/O (IN / OUT).
            0xE4..=0xE7 => {
                cur.advance(1)?;
                class = InsnClass::Privileged;
            }
            0xEC..=0xEF => {
                class = InsnClass::Privileged;
            }

            // CALL rel16/32, JMP rel16/32.
            0xE8 | 0xE9 => {
                cur.advance(imm_v)?;
                class = InsnClass::Branch;
            }

            // HLT, CLI, STI, CLD, STD: system / ABI-invariant state
            // (`CLD` guards Ring-0 entry against `CVE-2008-1367` backwards
            // string ops and must never be skipped or NOP-patched).
            0xF4 | 0xFA | 0xFB | 0xFC | 0xFD => {
                class = InsnClass::Privileged;
            }
            // CMC, CLC, STC.
            0xF5 | 0xF8 | 0xF9 => {
                class = InsnClass::General;
            }

            // Unary Grp3: /0 and /1 are TEST (carry immediate!), /2..=7 have none.
            0xF6 => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                if ((modrm >> 3) & 7) <= 1 {
                    cur.advance(1)?;
                }
                class = InsnClass::General;
            }
            0xF7 => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                if ((modrm >> 3) & 7) <= 1 {
                    cur.advance(imm_v)?;
                }
                class = InsnClass::General;
            }

            // Grp4 (0xFE: /0 INC, /1 DEC on r/m8).
            0xFE => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                if ((modrm >> 3) & 7) >= 2 {
                    return Err(DecodeError::InvalidOpcode);
                }
                rip_relative = rr;
                class = InsnClass::General;
            }

            // Grp5 (0xFF: /0 INC, /1 DEC, /2 CALL, /3 CALLF, /4 JMP, /5 JMPF, /6 PUSH).
            0xFF => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                let reg = (modrm >> 3) & 7;
                if reg == 7 {
                    return Err(DecodeError::InvalidOpcode);
                }
                rip_relative = rr;
                class = match reg {
                    0 | 1 => InsnClass::General,
                    6 => InsnClass::Stack,
                    _ => InsnClass::Branch,
                };
            }

            // 0x40..=0x4F, 0x0F, 0x62, 0xC4, 0xC5 were already handled in prefix/escape decode.
            _ => return Err(DecodeError::InvalidOpcode),
        },

        Map::Two0F => match op {
            // Invalid in 64-bit mode / 3-byte escape placeholders.
            0x04 | 0x0A | 0x0C | 0x24..=0x27 | 0x36 | 0x38 | 0x39 | 0x3A..=0x3F | 0x7A | 0x7B => {
                return Err(DecodeError::InvalidOpcode);
            }

            // Privileged 2-byte instructions without ModR/M.
            0x05..=0x09 | 0x30 | 0x32..=0x35 | 0x37 | 0xAA => {
                class = InsnClass::Privileged;
            }

            // Unprivileged 2-byte instructions without ModR/M (RDTSC, FEMMS, EMMS, CPUID, BSWAP).
            0x0E | 0x31 | 0x77 | 0xA2 | 0xC8..=0xCF => {
                class = InsnClass::General;
            }

            // UD2 (no ModR/M).
            0x0B => {
                class = InsnClass::Trap;
            }

            // PUSH/POP FS/GS (no ModR/M).
            0xA0 | 0xA1 | 0xA8 | 0xA9 => {
                class = InsnClass::Stack;
            }

            // Jcc rel16/32 (no ModR/M).
            0x80..=0x8F => {
                cur.advance(imm_v)?;
                class = InsnClass::Branch;
            }

            // UD1 (0xB9) and UD0 (0xFF) take a ModR/M byte.
            0xB9 | 0xFF => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::Trap;
            }

            // Multi-byte NOP (`0F 1F /0`, plus CET `F3 0F 1E FA` ENDBR64).
            0x1F => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = if ((modrm >> 3) & 7) == 0 && !has_lock {
                    InsnClass::Nop
                } else {
                    InsnClass::General
                };
            }
            0x1E => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = if has_f3 {
                    InsnClass::Nop
                } else {
                    InsnClass::General
                };
            }

            // Privileged descriptor / control / debug register ops with ModR/M.
            0x00 | 0x01 | 0x20..=0x23 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::Privileged;
            }

            // 2-byte opcodes with ModR/M + 1-byte immediate.
            0x0F | 0x70..=0x73 | 0xA4 | 0xAC | 0xBA | 0xC2 | 0xC4..=0xC6 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                cur.advance(1)?;
                class = InsnClass::General;
            }

            // 0x78: VMREAD (no prefix -> 0B imm, privileged) vs SSE4A EXTRQ/INSERTQ (66/F2 -> 2B imm).
            0x78 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                if has_66 || has_f2 {
                    cur.advance(2)?;
                    class = InsnClass::General;
                } else {
                    class = InsnClass::Privileged;
                }
            }
            // 0x79: VMWRITE (no prefix -> privileged) vs SSE4A EXTRQ/INSERTQ reg (66/F2).
            0x79 => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = if has_66 || has_f2 {
                    InsnClass::General
                } else {
                    InsnClass::Privileged
                };
            }

            // 0xAE: FXSAVE/LDMXCSR/LFENCE/MFENCE/SFENCE/CLFLUSH, plus
            // `F3 0F AE /2..=3` (`WRFSBASE`/`WRGSBASE` in `mod == 3`, which
            // mutate segment base MSRs and must be classified Privileged).
            0xAE => {
                let (modrm, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                let reg = (modrm >> 3) & 7;
                class = if has_f3 && (modrm >> 6) == 3 && (reg == 2 || reg == 3) {
                    InsnClass::Privileged
                } else {
                    InsnClass::General
                };
            }

            // All remaining valid 0F xx opcodes use ModR/M with no immediate
            // (CMOVcc, SETcc, MOVZX/SX, BTx reg, BSF/BSR/TZCNT/LZCNT, IMUL,
            // CMPXCHG, XADD, MOVUPS/MOVAPS/SSE/MMX, etc.).
            _ => {
                let (_, rr) = consume_modrm(&mut cur)?;
                rip_relative = rr;
                class = InsnClass::General;
            }
        },

        Map::Three38 => {
            // Every 0F 38 xx opcode takes ModR/M and 0 immediate bytes.
            let (_, rr) = consume_modrm(&mut cur)?;
            rip_relative = rr;
            class = InsnClass::General;
        }

        Map::Three3A => {
            // Every 0F 3A xx opcode takes ModR/M and a 1-byte immediate.
            let (_, rr) = consume_modrm(&mut cur)?;
            rip_relative = rr;
            cur.advance(1)?;
            class = InsnClass::General;
        }
    }

    // Any write/ALU targeting RSP explicitly in register-direct mode
    // is stack-mutating even when encoded as a general ALU/MOV op.
    let final_class = if class == InsnClass::General && touches_rsp_dest(bytes, cur.pos) {
        InsnClass::Stack
    } else {
        class
    };

    Ok(DecodedInsn {
        len: cur.pos as u8,
        class: final_class,
        has_lock,
        rip_relative,
        opcode: op,
    })
}

/// Conservative check for general-purpose instructions whose destination
/// operand is `RSP`/`ESP`/`SP`: patching or skipping an instruction that
/// adjusts the stack pointer (e.g. `sub rsp, 0x20` or `mov rsp, rbp`)
/// would desynchronize the kernel stack frame.
fn touches_rsp_dest(bytes: &[u8], total_len: usize) -> bool {
    let slice = match bytes.get(..total_len) {
        Some(s) => s,
        None => return false,
    };
    let mut idx = 0usize;
    let mut rex: u8 = 0;
    while idx < slice.len() {
        let b = slice[idx];
        match b {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 => {
                rex = 0;
                idx += 1;
            }
            0x40..=0x4F => {
                rex = b;
                idx += 1;
            }
            _ => break,
        }
    }
    let Some(&op) = slice.get(idx) else {
        return false;
    };
    let rex_r = (rex & 0x04) != 0;
    let rex_b = (rex & 0x01) != 0;

    // `MOV rSP, imm` (`0xBC` without REX.B -> ESP/RSP; `0xB4` with REX -> SPL).
    if op == 0xBC && !rex_b {
        return true;
    }
    if op == 0xB4 && rex != 0 && !rex_b {
        return true;
    }
    // `XCHG rAX, rSP` (`0x94` without REX.B).
    if op == 0x94 && !rex_b {
        return true;
    }

    // Two-byte `0x0F xx` instructions that write `RSP`/`ESP`/`SP`
    // (`BSWAP rsp`, `CMOVcc rsp, ...`, `IMUL rsp, ...`, `MOVZX/MOVSX`,
    // `BSF/BSR/LZCNT/TZCNT/POPCNT`, `CMPXCHG`, `XADD`, `LSS/LFS/LGS`,
    // `Grp9 RDRAND/RDSEED`, `BTC/BTR/BTS`).
    if op == 0x0F {
        let Some(&op2) = slice.get(idx + 1) else {
            return false;
        };
        if op2 == 0xCC && !rex_b {
            return true; // `BSWAP esp/rsp`
        }
        let Some(&modrm2) = slice.get(idx + 2) else {
            return false;
        };
        let mod2 = modrm2 >> 6;
        let reg2 = (modrm2 >> 3) & 7;
        let rm2 = modrm2 & 7;
        return match op2 {
            // `reg` is GPR destination.
            0x40..=0x4F
            | 0xAF
            | 0xB2
            | 0xB4..=0xB8
            | 0xBC..=0xBF => !rex_r && reg2 == 4,
            // `XADD r/m, reg` writes BOTH `r/m` and `reg`; `CMPXCHG` writes `r/m` (and `RAX`, not `RSP`).
            0xC0 | 0xC1 => (!rex_r && reg2 == 4) || (mod2 == 3 && !rex_b && rm2 == 4),
            0xB0 | 0xB1 | 0xAB | 0xB3 | 0xBB => mod2 == 3 && !rex_b && rm2 == 4,
            // `0F BA /5..=7` (`BTS`/`BTR`/`BTC` imm8; `/4` is read-only `BT`).
            0xBA => reg2 >= 5 && mod2 == 3 && !rex_b && rm2 == 4,
            // `0F C7` Grp9: `/6` `RDRAND`, `/7` `RDSEED` (`mod == 3`) write `r/m`.
            0xC7 => reg2 >= 6 && mod2 == 3 && !rex_b && rm2 == 4,
            _ => false,
        };
    }

    // Single-byte ALU/MOV/LEA/Shift/Grp1/Grp3/Grp5 with ModR/M.
    let Some(&modrm) = slice.get(idx + 1) else {
        return false;
    };
    let mod_bits = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;

    match op {
        // r/m is destination when mod == 3 and rm == 4 (!rex_b => RSP).
        0x00 | 0x01 | 0x08 | 0x09 | 0x10 | 0x11 | 0x18 | 0x19 | 0x20 | 0x21 | 0x28 | 0x29
        | 0x30 | 0x31 | 0x80 | 0x81 | 0x83 | 0x86 | 0x87 | 0x88 | 0x89 | 0xC0 | 0xC1 | 0xC6
        | 0xC7 | 0xD0..=0xD3 | 0xF6 | 0xF7 | 0xFE | 0xFF => {
            if op == 0x80 || op == 0x81 || op == 0x83 {
                // Grp1 `/7` is CMP (read-only); `/0..=6` mutate `r/m`.
                if reg == 7 {
                    return false;
                }
            }
            if (op == 0xF6 || op == 0xF7) && (reg <= 1 || reg >= 4) {
                // TEST (/0,/1) and MUL/IMUL/DIV/IDIV (/4..=7) don't write r/m
                // (they write RDX:RAX); NOT (/2) and NEG (/3) write r/m.
                return false;
            }
            if (op == 0x86 || op == 0x87) && !rex_r && reg == 4 {
                return true; // XCHG reg, r/m writes BOTH operands!
            }
            mod_bits == 3 && !rex_b && rm == 4
        }
        // `reg` is destination (`ADD/OR/.../MOV r, r/m`, `LEA r, m`, `IMUL r, r/m`).
        0x02 | 0x03 | 0x0A | 0x0B | 0x12 | 0x13 | 0x1A | 0x1B | 0x22 | 0x23 | 0x2A | 0x2B
        | 0x32 | 0x33 | 0x63 | 0x69 | 0x6B | 0x8A | 0x8B | 0x8D => !rex_r && reg == 4,
        _ => false,
    }
}

/// True iff `insn_bytes` (already decoded as a single complete
/// instruction) is an allowed replacement instruction inside a Ring 0
/// Surgeon live patch:
/// - Any architectural NOP (`InsnClass::Nop`), OR
/// - Register-zeroing `XOR r32, r32` (`31 /r` or `33 /r` with `mod == 3`,
///   `reg == rm`, matching `REX.R == REX.B`, no `REX.W`/`66`/`LOCK`
///   needed, and never targeting `ESP`/`RSP` — the safe `#DE` recovery
///   idiom that zeroes a destination register without touching memory or RSP).
fn is_allowed_patch_insn(insn_bytes: &[u8], dec: &DecodedInsn) -> bool {
    if dec.has_lock {
        return false;
    }
    if dec.class == InsnClass::Nop {
        return true;
    }
    // Check strictly for `XOR reg32, reg32` (`[REX] (31|33) mod=11 reg==rm`, not ESP).
    let (rex, op, modrm) = match insn_bytes {
        [op @ (0x31 | 0x33), modrm] => (0u8, *op, *modrm),
        [rex @ 0x40..=0x4F, op @ (0x31 | 0x33), modrm] => (*rex, *op, *modrm),
        _ => return false,
    };
    let _ = op;
    if (modrm >> 6) != 3 {
        return false;
    }
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    let rex_r = (rex & 0x04) != 0;
    let rex_b = (rex & 0x01) != 0;
    if reg != rm || rex_r != rex_b {
        return false;
    }
    // Forbid `xor esp, esp` (`reg == 4 && !rex_b`), while permitting `xor r12d, r12d`.
    !(reg == 4 && !rex_b)
}

/// Statically verify a proposed Ring 0 Surgeon machine-code patch
/// against the decoded faulting instruction before any `.text` write.
pub fn verify_patch(orig: &DecodedInsn, patch: &[u8]) -> Result<(), PatchError> {
    if patch.is_empty() || patch.len() != orig.len_usize() {
        return Err(PatchError::LengthMismatch);
    }
    if orig.has_lock
        || matches!(
            orig.class,
            InsnClass::Branch | InsnClass::Stack | InsnClass::Privileged
        )
    {
        return Err(PatchError::UnsafeTarget);
    }

    let mut off = 0usize;
    while off < patch.len() {
        let dec = decode(&patch[off..]).map_err(|_| PatchError::InvalidPatchEncoding)?;
        let end = off
            .checked_add(dec.len_usize())
            .filter(|&e| e <= patch.len())
            .ok_or(PatchError::InvalidPatchEncoding)?;
        if !is_allowed_patch_insn(&patch[off..end], &dec) {
            return Err(PatchError::DisallowedPatchInsn);
        }
        off = end;
    }
    Ok(())
}

/// Validate an externally proposed patch (run-655, Phase D): the
/// untrusted-source gate every daemon/host/model byte must pass
/// before it may touch `.text`. Stricter than `verify_patch` alone:
/// `orig` must decode as exactly one instruction consuming every
/// byte supplied (no trailing bytes a proposer could hide a second
/// site in), the target class must be exactly `General` (a NOP or
/// trap target needs no surgery; branch/stack/privileged/LOCK are
/// refused by `verify_patch`), and the patch must be exactly the
/// decoded length, tiling completely with NOP / xor-zeroing idioms
/// only. Returns the decoded target on success. The caller still
/// owes the site checks this pure function cannot see: single site
/// at the faulting rip, inside `.text`, skip-safe store class, and
/// live bytes still equal to `orig` at apply time.
pub fn validate_patch_proposal(orig: &[u8], patch: &[u8]) -> Result<DecodedInsn, PatchError> {
    if orig.is_empty() || orig.len() > MAX_INSN_LEN {
        return Err(PatchError::LengthMismatch);
    }
    let dec = decode(orig).map_err(|_| PatchError::InvalidPatchEncoding)?;
    if dec.len_usize() != orig.len() {
        return Err(PatchError::LengthMismatch);
    }
    if dec.class != InsnClass::General {
        return Err(PatchError::UnsafeTarget);
    }
    verify_patch(&dec, patch)?;
    Ok(dec)
}

/// Fill `dst` with Intel SDM recommended canonical multi-byte NOPs
/// (`1..=9` byte sequences repeated to cover any length cleanly).
pub fn fill_nops(dst: &mut [u8]) {
    const NOPS: [&[u8]; 9] = [
        &[0x90],
        &[0x66, 0x90],
        &[0x0F, 0x1F, 0x00],
        &[0x0F, 0x1F, 0x40, 0x00],
        &[0x0F, 0x1F, 0x44, 0x00, 0x00],
        &[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
        &[0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00],
        &[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    let mut off = 0usize;
    while off < dst.len() {
        let rem = (dst.len() - off).min(9);
        dst[off..off + rem].copy_from_slice(NOPS[rem - 1]);
        off += rem;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_surgeon_cases() {
        // `mov dword ptr [0x0], 0xdeadbeef` -> c7 04 25 00 00 00 00 ef be ad de (11 B)
        let null_store = [0xC7, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE];
        let d = decode(&null_store).unwrap();
        assert_eq!(d.len, 11);
        assert_eq!(d.class, InsnClass::General);
        assert!(!d.rip_relative);

        // 11x 0x90 NOP sled passes verify_patch.
        let sled = [0x90u8; 11];
        assert_eq!(verify_patch(&d, &sled), Ok(()));

        // Canonical multi-byte NOP fill (9B + 2B) also passes verify_patch!
        let mut multi = [0u8; 11];
        fill_nops(&mut multi);
        assert_eq!(verify_patch(&d, &multi), Ok(()));

        // Wrong patch length rejected.
        assert_eq!(verify_patch(&d, &[0x90; 10]), Err(PatchError::LengthMismatch));
        assert_eq!(verify_patch(&d, &[0x90; 12]), Err(PatchError::LengthMismatch));

        // `div ecx` -> f7 f1 (2 B): patched with `xor eax, eax` (31 c0) passes!
        let div_ecx = [0xF7, 0xF1];
        let d_div = decode(&div_ecx).unwrap();
        assert_eq!(d_div.len, 2);
        assert_eq!(d_div.class, InsnClass::General);
        assert_eq!(verify_patch(&d_div, &[0x31, 0xC0]), Ok(()));
        // `xor r12d, r12d` (45 31 e4, 3 B) on `idiv r8` (49 f7 f8, 3 B) passes!
        let idiv_r8 = decode(&[0x49, 0xF7, 0xF8]).unwrap();
        assert_eq!(idiv_r8.len, 3);
        assert_eq!(verify_patch(&idiv_r8, &[0x45, 0x31, 0xE4]), Ok(()));
        // `xor esp, esp` (31 e4) MUST be rejected!
        assert_eq!(
            verify_patch(&d_div, &[0x31, 0xE4]),
            Err(PatchError::DisallowedPatchInsn)
        );
        // `xor eax, ecx` (31 c8 — not zeroing!) MUST be rejected!
        assert_eq!(
            verify_patch(&d_div, &[0x31, 0xC8]),
            Err(PatchError::DisallowedPatchInsn)
        );

        // `ud2` -> 0f 0b (2 B Trap): patchable with NOPs.
        let ud2 = decode(&[0x0F, 0x0B]).unwrap();
        assert_eq!(ud2.len, 2);
        assert_eq!(ud2.class, InsnClass::Trap);
        assert_eq!(verify_patch(&ud2, &[0x66, 0x90]), Ok(()));
    }

    #[test]
    fn unsafe_targets_and_hostile_patches_refused() {
        // Control-flow, stack-mutating, LOCK-prefixed, and privileged targets cannot be patched.
        let call_rel = decode(&[0xE8, 0x11, 0x22, 0x33, 0x44]).unwrap();
        assert_eq!(call_rel.class, InsnClass::Branch);
        assert_eq!(verify_patch(&call_rel, &[0x90; 5]), Err(PatchError::UnsafeTarget));

        let sub_rsp = decode(&[0x48, 0x83, 0xEC, 0x20]).unwrap(); // sub rsp, 0x20
        assert_eq!(sub_rsp.class, InsnClass::Stack);
        assert_eq!(verify_patch(&sub_rsp, &[0x90; 4]), Err(PatchError::UnsafeTarget));

        let push_rbp = decode(&[0x55]).unwrap();
        assert_eq!(push_rbp.class, InsnClass::Stack);
        assert_eq!(verify_patch(&push_rbp, &[0x90]), Err(PatchError::UnsafeTarget));

        let lock_xadd = decode(&[0xF0, 0x48, 0x0F, 0xC1, 0x07]).unwrap();
        assert!(lock_xadd.has_lock);
        assert_eq!(verify_patch(&lock_xadd, &[0x90; 5]), Err(PatchError::UnsafeTarget));

        let wrmsr = decode(&[0x0F, 0x30]).unwrap();
        assert_eq!(wrmsr.class, InsnClass::Privileged);
        assert_eq!(verify_patch(&wrmsr, &[0x90; 2]), Err(PatchError::UnsafeTarget));

        // `cld` (0xFC), `std` (0xFD), and `wrgsbase rax` (F3 48 0F AE D8) must be Privileged/unpatchable.
        for sys_bytes in [&[0xFCu8][..], &[0xFD][..], &[0xF3, 0x48, 0x0F, 0xAE, 0xD8][..]] {
            let d_sys = decode(sys_bytes).unwrap();
            assert_eq!(d_sys.class, InsnClass::Privileged);
            let nops = [0x90u8; 5];
            assert_eq!(verify_patch(&d_sys, &nops[..sys_bytes.len()]), Err(PatchError::UnsafeTarget));
        }

        // Two-byte `0x0F` RSP-writing instructions (`cmovne rsp, rax`, `imul rsp, rcx`,
        // `xadd rsp, rax`, `bswap rsp`, `rdrand rsp`) MUST be classified Stack/unpatchable!
        for rsp_op in [
            &[0x48u8, 0x0F, 0x45, 0xE0][..], // cmovne rsp, rax
            &[0x48, 0x0F, 0xAF, 0xE1][..],   // imul rsp, rcx
            &[0x48, 0x0F, 0xC1, 0xC4][..],   // xadd rsp, rax
            &[0x48, 0x0F, 0xCC][..],         // bswap rsp
            &[0x48, 0x0F, 0xC7, 0xF4][..],   // rdrand rsp
        ] {
            let d_rsp = decode(rsp_op).unwrap();
            assert_eq!(d_rsp.class, InsnClass::Stack, "missed RSP write on {:02x?}", rsp_op);
            let nops = [0x90u8; 4];
            assert_eq!(verify_patch(&d_rsp, &nops[..rsp_op.len()]), Err(PatchError::UnsafeTarget));
        }

        // Hostile patches (privileged cli/hlt, int3, ret, memory store, truncated multi-byte NOP) rejected.
        let mov_rax = decode(&[0x48, 0x8B, 0x00]).unwrap(); // mov rax, [rax] (3 B)
        assert_eq!(
            verify_patch(&mov_rax, &[0xFA, 0x90, 0x90]), // cli; nop; nop
            Err(PatchError::DisallowedPatchInsn)
        );
        assert_eq!(
            verify_patch(&mov_rax, &[0xC3, 0x90, 0x90]), // ret; nop; nop
            Err(PatchError::DisallowedPatchInsn)
        );
        assert_eq!(
            verify_patch(&mov_rax, &[0x0F, 0x1F, 0x44]), // truncated 5B NOP inside 3B window!
            Err(PatchError::InvalidPatchEncoding)
        );
    }

    #[test]
    fn length_cap_and_corner_encodings() {
        // Empty and truncated inputs.
        assert_eq!(decode(&[]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x48]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x0F]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7]), Err(DecodeError::Truncated));

        // `movabs rax, imm64` -> 48 b8 + 8B = 10 B; without REX.W (`b8`) -> 5 B; `66 b8` -> 4 B.
        assert_eq!(decode(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap().len, 10);
        assert_eq!(decode(&[0xB8, 1, 2, 3, 4]).unwrap().len, 5);
        assert_eq!(decode(&[0x66, 0xB8, 1, 2]).unwrap().len, 4);

        // Exact 15-byte NOP passes; 16-byte prefix flood fails TooLong.
        let mut nop15 = [0x66u8; 15];
        nop15[14] = 0x90;
        assert_eq!(decode(&nop15).unwrap().len, 15);

        let mut nop16 = [0x66u8; 16];
        nop16[15] = 0x90;
        assert_eq!(decode(&nop16), Err(DecodeError::TooLong));

        // RIP-relative `lea rax, [rip + 0x12345678]` -> 48 8d 05 78 56 34 12 (7 B).
        let lea_rip = decode(&[0x48, 0x8D, 0x05, 0x78, 0x56, 0x34, 0x12]).unwrap();
        assert_eq!(lea_rip.len, 7);
        assert!(lea_rip.rip_relative);

        // Invalid 64-bit opcodes (`push es` = 0x06, `into` = 0xCE, `lea rax, rax` = 48 8d c0).
        assert_eq!(decode(&[0x06]), Err(DecodeError::InvalidOpcode));
        assert_eq!(decode(&[0xCE]), Err(DecodeError::InvalidOpcode));
        assert_eq!(decode(&[0x48, 0x8D, 0xC0]), Err(DecodeError::InvalidOpcode));

        // AVX2 VEX 2-byte (`vzeroupper`: c5 f8 77 -> 3 B) and 3-byte (`vperm2i128`: c4 e3 7d 46 c0 01 -> 6 B).
        assert_eq!(decode(&[0xC5, 0xF8, 0x77]).unwrap().len, 3);
        assert_eq!(decode(&[0xC4, 0xE3, 0x7D, 0x46, 0xC0, 0x01]).unwrap().len, 6);
    }

    #[test]
    fn differential_objdump_over_real_elf_code() {
        // Parse `objdump -d` on real x86-64 ELF binaries in the repo and
        // assert our decoder agrees 100% on instruction lengths across
        // thousands of compiler-emitted instructions!
        use std::process::Command;

        let candidates = [
            "../kernel/user/hello.elf",
            "../kernel/user/busybox",
            "../kernel/user/htop",
        ];
        let mut total_checked = 0usize;
        for rel in candidates {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
            if !path.exists() {
                continue;
            }
            let out = Command::new("objdump")
                .args(["-d", "-w", "--no-show-raw-insn"])
                .arg(&path)
                .output();
            let Ok(out) = out else { continue };
            if !out.status.success() {
                continue;
            }
            // Run WITH raw insn bytes so each line gives exact ground-truth hex bytes + mnemonic!
            let raw = Command::new("objdump")
                .args(["-d", "-w"])
                .arg(&path)
                .output()
                .unwrap();
            let text = std::string::String::from_utf8_lossy(&raw.stdout);
            for line in text.lines() {
                // Format: `  401000:\t48 83 ec 08          \tsub    $0x8,%rsp`
                let Some((_addr, rest)) = line.split_once(":\t") else {
                    continue;
                };
                let Some((hex_part, disasm)) = rest.split_once('\t') else {
                    continue;
                };
                let dis = disasm.trim();
                if dis.starts_with("(bad)") || dis.starts_with(".byte") || dis.starts_with("data16") {
                    continue;
                }
                let mut insn_bytes = std::vec::Vec::with_capacity(15);
                let mut ok_hex = true;
                for tok in hex_part.split_whitespace() {
                    if tok.len() == 2 {
                        if let Ok(b) = u8::from_str_radix(tok, 16) {
                            insn_bytes.push(b);
                            continue;
                        }
                    }
                    ok_hex = false;
                    break;
                }
                if !ok_hex || insn_bytes.is_empty() || insn_bytes.len() > MAX_INSN_LEN {
                    continue;
                }
                // Pad trailing garbage bytes so the decoder must stop on its
                // own at the exact instruction boundary rather than relying on EOF!
                let mut padded = insn_bytes.clone();
                padded.extend_from_slice(&[0xCC; 16]);
                match decode(&padded) {
                    Ok(dec) => {
                        assert_eq!(
                            dec.len_usize(),
                            insn_bytes.len(),
                            "length mismatch in {:?} on `{}`: bytes {:02x?}, got {}",
                            rel,
                            dis,
                            insn_bytes,
                            dec.len
                        );
                        total_checked += 1;
                    }
                    Err(e) => {
                        panic!(
                            "decode failed in {:?} on `{}`: bytes {:02x?} -> {:?}",
                            rel, dis, insn_bytes, e
                        );
                    }
                }
            }
            if total_checked >= 50_000 {
                break;
            }
        }
        assert!(
            total_checked > 1_000,
            "expected >1000 differential instructions, checked {total_checked}"
        );
    }

    #[test]
    fn external_patch_proposal_gate() {
        // run-655: the untrusted-source gate. Target: the type-0
        // injection store `mov dword ptr [rax], 0xdeadbeef`
        // (c7 00 ef be ad de, 6 B, General).
        let store = [0xC7, 0x00, 0xEF, 0xBE, 0xAD, 0xDE];
        // xor eax,eax + NOP sled: the deterministic daemon proposal.
        let good = [0x31, 0xC0, 0x90, 0x90, 0x90, 0x90];
        let dec = validate_patch_proposal(&store, &good).unwrap();
        assert_eq!(dec.len, 6);
        // Pure NOP sled also passes.
        assert!(validate_patch_proposal(&store, &[0x90; 6]).is_ok());
        // Hostile patch bytes: ret sled, cli, xor esp,esp,
        // non-zeroing xor, truncated multi-byte NOP tiling.
        for bad in [
            [0xC3, 0x90, 0x90, 0x90, 0x90, 0x90],
            [0xFA, 0x90, 0x90, 0x90, 0x90, 0x90],
            [0x31, 0xE4, 0x90, 0x90, 0x90, 0x90],
            [0x31, 0xC8, 0x90, 0x90, 0x90, 0x90],
            [0x66, 0x0F, 0x1F, 0x84, 0x00, 0x90], // 9B NOP in a 6B window
            [0xEB, 0xFE, 0x90, 0x90, 0x90, 0x90], // jmp $
            [0xE8, 0x00, 0x00, 0x00, 0x00, 0x90],
        ] {
            assert!(validate_patch_proposal(&store, &bad).is_err(), "{bad:02x?}");
        }
        // Length discipline both ways.
        assert_eq!(
            validate_patch_proposal(&store, &good[..5]),
            Err(PatchError::LengthMismatch)
        );
        assert_eq!(
            validate_patch_proposal(&store, &[0x90; 7]),
            Err(PatchError::LengthMismatch)
        );
        // Trailing bytes after the target instruction: the proposer
        // may not smuggle a second site past the length check.
        let trailing = [0xC7, 0x00, 0xEF, 0xBE, 0xAD, 0xDE, 0x90];
        assert_eq!(
            validate_patch_proposal(&trailing, &[0x90; 7]),
            Err(PatchError::LengthMismatch)
        );
        // Non-General targets refused even with a clean sled:
        // call rel32 (Branch), ud2 (Trap), nop (Nop), lock add.
        assert_eq!(
            validate_patch_proposal(&[0xE8, 0, 0, 0, 0], &[0x90; 5]),
            Err(PatchError::UnsafeTarget)
        );
        assert_eq!(
            validate_patch_proposal(&[0x0F, 0x0B], &[0x66, 0x90]),
            Err(PatchError::UnsafeTarget)
        );
        assert_eq!(
            validate_patch_proposal(&[0x90], &[0x90]),
            Err(PatchError::UnsafeTarget)
        );
        assert!(validate_patch_proposal(&[0xF0, 0x01, 0x00], &[0x90; 3]).is_err());
        // Empty / oversize originals.
        assert!(validate_patch_proposal(&[], &[]).is_err());
        assert!(validate_patch_proposal(&[0x90; 16], &[0x90; 16]).is_err());
    }
}
