//! lib/asn1_decoder.c — BER/DER/CER decoder, verbatim port.
//! The decoder is a bytecode VM driven by asn1_compiler-produced machines.
//! Actions are `FnMut`-free plain fn pointers receiving a context pointer.

pub const ASN1_OP_MATCH: u8 = 0x00;
pub const ASN1_OP_MATCH_OR_SKIP: u8 = 0x01;
pub const ASN1_OP_MATCH_ACT: u8 = 0x02;
pub const ASN1_OP_MATCH_ACT_OR_SKIP: u8 = 0x03;
pub const ASN1_OP_MATCH_JUMP: u8 = 0x04;
pub const ASN1_OP_MATCH_JUMP_OR_SKIP: u8 = 0x05;
pub const ASN1_OP_MATCH_ANY: u8 = 0x08;
pub const ASN1_OP_MATCH_ANY_OR_SKIP: u8 = 0x09;
pub const ASN1_OP_MATCH_ANY_ACT: u8 = 0x0a;
pub const ASN1_OP_MATCH_ANY_ACT_OR_SKIP: u8 = 0x0b;
pub const ASN1_OP_COND_MATCH_OR_SKIP: u8 = 0x11;
pub const ASN1_OP_COND_MATCH_ACT_OR_SKIP: u8 = 0x13;
pub const ASN1_OP_COND_MATCH_JUMP_OR_SKIP: u8 = 0x15;
pub const ASN1_OP_COND_MATCH_ANY: u8 = 0x18;
pub const ASN1_OP_COND_MATCH_ANY_OR_SKIP: u8 = 0x19;
pub const ASN1_OP_COND_MATCH_ANY_ACT: u8 = 0x1a;
pub const ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP: u8 = 0x1b;
pub const ASN1_OP__MATCHES_TAG: u8 = ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP;
pub const ASN1_OP_COND_FAIL: u8 = 0x1c;
pub const ASN1_OP_COMPLETE: u8 = 0x1d;
pub const ASN1_OP_ACT: u8 = 0x1e;
pub const ASN1_OP_MAYBE_ACT: u8 = 0x1f;
pub const ASN1_OP_END_SEQ: u8 = 0x20;
pub const ASN1_OP_END_SET: u8 = 0x21;
pub const ASN1_OP_END_SEQ_OF: u8 = 0x22;
pub const ASN1_OP_END_SET_OF: u8 = 0x23;
pub const ASN1_OP_END_SEQ_ACT: u8 = 0x24;
pub const ASN1_OP_END_SET_ACT: u8 = 0x25;
pub const ASN1_OP_END_SEQ_OF_ACT: u8 = 0x26;
pub const ASN1_OP_END_SET_OF_ACT: u8 = 0x27;
pub const ASN1_OP_RETURN: u8 = 0x28;
pub const ASN1_OP__NR: usize = 0x29;

pub const ASN1_OP_MATCH__SKIP: u8 = 0x01;
pub const ASN1_OP_MATCH__ACT: u8 = 0x02;
pub const ASN1_OP_MATCH__JUMP: u8 = 0x04;
pub const ASN1_OP_MATCH__ANY: u8 = 0x08;
pub const ASN1_OP_MATCH__COND: u8 = 0x10;
pub const ASN1_OP_END__SET: u8 = 0x01;
pub const ASN1_OP_END__OF: u8 = 0x02;
pub const ASN1_OP_END__ACT: u8 = 0x04;

pub const ASN1_EOC: u8 = 0;
pub const ASN1_LONG_TAG: u8 = 31;
pub const ASN1_PRIM: u8 = 0;
pub const ASN1_CONS_BIT: u8 = 0x20;
pub const ASN1_INDEFINITE_LENGTH: u8 = 0x80;

pub const FLAG_INDEFINITE_LENGTH: u8 = 0x01;
pub const FLAG_MATCHED: u8 = 0x02;
pub const FLAG_LAST_MATCHED: u8 = 0x04;
pub const FLAG_CONS: u8 = 0x20;

pub const NR_CONS_STACK: usize = 10;
pub const NR_JUMP_STACK: usize = 10;

pub const EMSGSIZE: i32 = -90;
pub const EBADMSG: i32 = -74;

/// asn1_op_lengths[ASN1_OP__NR]: OPC TAG JMP ACT
pub fn asn1_op_lengths(op: u8) -> usize {
    match op {
        ASN1_OP_MATCH | ASN1_OP_MATCH_OR_SKIP => 1 + 1,
        ASN1_OP_MATCH_ACT | ASN1_OP_MATCH_ACT_OR_SKIP => 1 + 1 + 1,
        ASN1_OP_MATCH_JUMP | ASN1_OP_MATCH_JUMP_OR_SKIP => 1 + 1 + 1,
        ASN1_OP_MATCH_ANY | ASN1_OP_MATCH_ANY_OR_SKIP => 1,
        ASN1_OP_MATCH_ANY_ACT | ASN1_OP_MATCH_ANY_ACT_OR_SKIP => 1 + 1,
        ASN1_OP_COND_MATCH_OR_SKIP => 1 + 1,
        ASN1_OP_COND_MATCH_ACT_OR_SKIP => 1 + 1 + 1,
        ASN1_OP_COND_MATCH_JUMP_OR_SKIP => 1 + 1 + 1,
        ASN1_OP_COND_MATCH_ANY | ASN1_OP_COND_MATCH_ANY_OR_SKIP => 1,
        ASN1_OP_COND_MATCH_ANY_ACT | ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP => 1 + 1,
        ASN1_OP_COND_FAIL | ASN1_OP_COMPLETE | ASN1_OP_RETURN => 1,
        ASN1_OP_ACT | ASN1_OP_MAYBE_ACT => 1 + 1,
        ASN1_OP_END_SEQ | ASN1_OP_END_SET => 1,
        ASN1_OP_END_SEQ_OF | ASN1_OP_END_SET_OF => 1 + 1,
        ASN1_OP_END_SEQ_ACT | ASN1_OP_END_SET_ACT => 1 + 1,
        ASN1_OP_END_SEQ_OF_ACT | ASN1_OP_END_SET_OF_ACT => 1 + 1 + 1,
        _ => 0,
    }
}

// SAFETY: the type itself carries no behavior; instances must uphold the
// decoder's contract (valid fn pointers, slices within the given data).
pub type ActionFn = unsafe extern "C" fn(
    context: *mut u8,
    hdrlen: usize,
    tag: u8,
    value: *const u8,
    vlen: usize,
) -> i32;

pub struct Asn1Decoder {
    pub machine: &'static [u8],
    pub actions: &'static [ActionFn],
}

/// Find the length of an indefinite length object.
/// Returns Ok((new_dp, len)) or Err(()) with dp updated through `dp_out`.
fn asn1_find_indefinite_length(
    data: &[u8],
    datalen: usize,
    dp_inout: &mut usize,
    errmsg_out: &mut &'static str,
) -> Result<usize, ()> {
    let start_dp = *dp_inout;
    let mut dp = *dp_inout;
    let mut indef_level: i32 = 1;
    let mut len: usize;

    'next_tag: loop {
        if datalen - dp < 2 {
            if datalen == dp {
                *errmsg_out = "Missing EOC in indefinite len cons";
                *dp_inout = dp;
                return Err(());
            }
            *errmsg_out = "Data overrun error";
            *dp_inout = dp;
            return Err(());
        }

        let tag = data[dp];
        dp += 1;
        if tag == ASN1_EOC {
            if data[dp] != 0 {
                *errmsg_out = "Invalid length EOC";
                *dp_inout = dp;
                return Err(());
            }
            dp += 1;
            indef_level -= 1;
            if indef_level <= 0 {
                *dp_inout = dp;
                return Ok(dp - start_dp);
            }
            continue 'next_tag;
        }

        if (tag & 0x1f) == ASN1_LONG_TAG {
            loop {
                if datalen - dp < 2 {
                    *errmsg_out = "Data overrun error";
                    *dp_inout = dp;
                    return Err(());
                }
                let tmp = data[dp];
                dp += 1;
                if tmp & 0x80 == 0 {
                    break;
                }
            }
        }

        len = data[dp] as usize;
        dp += 1;
        if len <= 0x7f {
            // check_length
            if len > datalen - dp {
                *errmsg_out = "Data overrun error";
                *dp_inout = dp;
                return Err(());
            }
            dp += len;
            continue 'next_tag;
        }

        if len == ASN1_INDEFINITE_LENGTH as usize {
            if (tag & ASN1_CONS_BIT) == (ASN1_PRIM << 5) {
                *errmsg_out = "Indefinite len primitive not permitted";
                *dp_inout = dp;
                return Err(());
            }
            indef_level += 1;
            continue 'next_tag;
        }

        let n = len - 0x80;
        if n > core::mem::size_of::<usize>() - 1 {
            *errmsg_out = "Unsupported length";
            *dp_inout = dp;
            return Err(());
        }
        if n > datalen - dp {
            *errmsg_out = "Data overrun error";
            *dp_inout = dp;
            return Err(());
        }
        len = 0;
        for _ in 0..n {
            len <<= 8;
            len |= data[dp] as usize;
            dp += 1;
        }
        if len > datalen - dp {
            *errmsg_out = "Data overrun error";
            *dp_inout = dp;
            return Err(());
        }
        dp += len;
    }
}

/// asn1_ber_decoder: decode BER/DER/CER ASN.1 according to a bytecode
/// pattern produced by asn1_compiler.
///
/// LIMITATIONS (upstream): datalen <= 65535; cons stack 10 deep; SET not
/// really supported.
///
/// # Safety
///
/// Caller must ensure `actions` entries are valid fn pointers and that
/// `context` remains valid for the duration of the call; `context` is
/// passed opaquely to the action functions.
// SAFETY: caller must provide valid fn pointers in `actions` and a valid
// `context`; data slices are read within [0, datalen). Contract (upstream,
// enforced by callers like public_key.c): `datalen <= data.len()` and every
// machine action reference < `actions.len()` — a violation is a checked
// index panic in Rust, never an OOB read (CVE-2026-64448/CVE-2026-89720
// are the kernel-side instances of that caller class).
pub unsafe fn asn1_ber_decoder(
    decoder: &Asn1Decoder,
    context: *mut u8,
    data: &[u8],
    datalen_in: usize,
) -> i32 {
    let mut datalen = datalen_in;
    let machine = decoder.machine;
    let actions = decoder.actions;
    let machlen = decoder.machine.len();

    let mut tag: u8 = 0;
    let mut csp: u8 = 0;
    let mut jsp: u8 = 0;
    #[allow(unused_assignments)]
    let mut optag: u8;
    let mut hdr: u8 = 0;
    let mut pc: usize = 0;
    let mut dp: usize = 0;
    let mut tdp: usize = 0;
    let mut len: usize = 0;

    let mut flags: u8 = 0;

    let mut cons_dp_stack = [0u16; NR_CONS_STACK];
    let mut cons_datalen_stack = [0u16; NR_CONS_STACK];
    let mut cons_hdrlen_stack = [0u8; NR_CONS_STACK];
    let mut jump_stack = [0u8; NR_JUMP_STACK];

    if datalen > 65535 {
        return EMSGSIZE;
    }

    // machine reads: machine[pc + k]; helper mirroring the C pointer math
    macro_rules! mbyte {
        ($off:expr) => {
            machine[pc + $off]
        };
    }

    'next_op: loop {
        if pc >= machlen {
            /* Machine overrun error */
            break 'next_op;
        }
        let op = machine[pc];
        if pc + asn1_op_lengths(op) > machlen {
            /* Machine overrun error */
            break 'next_op;
        }

        // If this command is meant to match a tag, do that first.
        if op <= ASN1_OP__MATCHES_TAG {
            // Skip conditional matches if possible
            if (op & ASN1_OP_MATCH__COND != 0 && flags & FLAG_MATCHED != 0)
                || (op & ASN1_OP_MATCH__SKIP != 0 && dp == datalen)
            {
                flags &= !FLAG_LAST_MATCHED;
                pc += asn1_op_lengths(op);
                continue 'next_op;
            }

            flags = 0;
            hdr = 2;

            // Extract a tag from the data
            if datalen - dp < 2 {
                /* Data overrun error */
                break 'next_op;
            }
            tag = data[dp];
            dp += 1;
            if (tag & 0x1f) == ASN1_LONG_TAG {
                /* Long tag not supported */
                break 'next_op;
            }

            if op & ASN1_OP_MATCH__ANY != 0 {
                // any tag
            } else {
                optag = mbyte!(1);
                flags |= optag & FLAG_CONS;

                // Determine whether the tag matched
                let mut tmp = optag ^ tag;
                tmp &= !(optag & ASN1_CONS_BIT);
                if tmp != 0 {
                    // All odd-numbered tags are MATCH_OR_SKIP.
                    if op & ASN1_OP_MATCH__SKIP != 0 {
                        pc += asn1_op_lengths(op);
                        dp -= 1;
                        continue 'next_op;
                    }
                    /* Unexpected tag */
                    break 'next_op;
                }
            }
            flags |= FLAG_MATCHED;

            len = data[dp] as usize;
            dp += 1;
            if len > 0x7f {
                if len == ASN1_INDEFINITE_LENGTH as usize {
                    // Indefinite length
                    if tag & ASN1_CONS_BIT == 0 {
                        /* Indefinite len primitive not permitted */
                        break 'next_op;
                    }
                    flags |= FLAG_INDEFINITE_LENGTH;
                    if 2 > datalen - dp {
                        /* Data overrun error */
                        break 'next_op;
                    }
                } else {
                    let n = (len as i32) - 0x80;
                    if n > 2 {
                        /* Unsupported length */
                        break 'next_op;
                    }
                    if (n as usize) > datalen - dp {
                        /* Data overrun error */
                        break 'next_op;
                    }
                    hdr += n as u8;
                    len = 0;
                    for _ in 0..n {
                        len <<= 8;
                        len |= data[dp] as usize;
                        dp += 1;
                    }
                    if len > datalen - dp {
                        /* Data overrun error */
                        break 'next_op;
                    }
                }
            } else {
                if len > datalen - dp {
                    /* Data overrun error */
                    break 'next_op;
                }
            }

            if flags & FLAG_CONS != 0 {
                // For expected compound forms, stack the positions of the
                // start and end of the data.
                if csp as usize >= NR_CONS_STACK {
                    /* Cons stack overflow */
                    break 'next_op;
                }
                cons_dp_stack[csp as usize] = dp as u16;
                cons_hdrlen_stack[csp as usize] = hdr;
                if flags & FLAG_INDEFINITE_LENGTH == 0 {
                    cons_datalen_stack[csp as usize] = datalen as u16;
                    datalen = dp + len;
                } else {
                    cons_datalen_stack[csp as usize] = 0;
                }
                csp += 1;
            }

            tdp = dp;
        }

        // Decide how to handle the operation
        match op {
            ASN1_OP_MATCH
            | ASN1_OP_MATCH_OR_SKIP
            | ASN1_OP_MATCH_ACT
            | ASN1_OP_MATCH_ACT_OR_SKIP
            | ASN1_OP_MATCH_ANY
            | ASN1_OP_MATCH_ANY_OR_SKIP
            | ASN1_OP_MATCH_ANY_ACT
            | ASN1_OP_MATCH_ANY_ACT_OR_SKIP
            | ASN1_OP_COND_MATCH_OR_SKIP
            | ASN1_OP_COND_MATCH_ACT_OR_SKIP
            | ASN1_OP_COND_MATCH_ANY
            | ASN1_OP_COND_MATCH_ANY_OR_SKIP
            | ASN1_OP_COND_MATCH_ANY_ACT
            | ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP => {
                if flags & FLAG_CONS == 0 && flags & FLAG_INDEFINITE_LENGTH != 0 {
                    let mut tmp = dp;
                    let mut em: &'static str = "";
                    match asn1_find_indefinite_length(data, datalen, &mut tmp, &mut em) {
                        Ok(l) => len = l,
                        Err(()) => {
                            break 'next_op; // em names the error (pr_debug only upstream)
                        }
                    }
                }

                if op & ASN1_OP_MATCH__ACT != 0 {
                    let act = if op & ASN1_OP_MATCH__ANY != 0 {
                        mbyte!(1)
                    } else {
                        mbyte!(2)
                    };
                    let ret = (actions[act as usize])(
                        context,
                        hdr as usize,
                        tag,
                        data.as_ptr().add(dp),
                        len,
                    );
                    if ret < 0 {
                        return ret;
                    }
                }

                if flags & FLAG_CONS == 0 {
                    dp += len;
                }
                pc += asn1_op_lengths(op);
                continue 'next_op;
            }

            ASN1_OP_MATCH_JUMP | ASN1_OP_MATCH_JUMP_OR_SKIP | ASN1_OP_COND_MATCH_JUMP_OR_SKIP => {
                if jsp as usize == NR_JUMP_STACK {
                    /* Jump stack overflow */
                    break 'next_op;
                }
                jump_stack[jsp as usize] = (pc + asn1_op_lengths(op)) as u8;
                jsp += 1;
                pc = mbyte!(2) as usize;
                continue 'next_op;
            }

            ASN1_OP_COND_FAIL => {
                if flags & FLAG_MATCHED == 0 {
                    /* Unexpected tag */
                    break 'next_op;
                }
                pc += asn1_op_lengths(op);
                continue 'next_op;
            }

            ASN1_OP_COMPLETE => {
                if jsp != 0 || csp != 0 {
                    return EBADMSG;
                }
                return 0;
            }

            ASN1_OP_END_SET
            | ASN1_OP_END_SET_ACT
            | ASN1_OP_END_SEQ
            | ASN1_OP_END_SEQ_OF
            | ASN1_OP_END_SET_OF
            | ASN1_OP_END_SEQ_ACT
            | ASN1_OP_END_SET_OF_ACT
            | ASN1_OP_END_SEQ_OF_ACT => {
                if (op == ASN1_OP_END_SET || op == ASN1_OP_END_SET_ACT) && flags & FLAG_MATCHED == 0
                {
                    /* Unexpected tag */
                    break 'next_op;
                }
                if csp as usize == 0 {
                    /* Cons stack underflow */
                    break 'next_op;
                }
                csp -= 1;
                let c = csp as usize;
                tdp = cons_dp_stack[c] as usize;
                hdr = cons_hdrlen_stack[c];
                let mut l = datalen;
                datalen = cons_datalen_stack[c] as usize;
                if datalen == 0 {
                    // Indefinite length - check for the EOC.
                    datalen = l;
                    if datalen - dp < 2 {
                        /* Data overrun error */
                        break 'next_op;
                    }
                    if data[dp] != 0 {
                        dp += 1;
                        if op & ASN1_OP_END__OF != 0 {
                            dp -= 1;
                            csp += 1;
                            pc = mbyte!(1) as usize;
                            continue 'next_op;
                        }
                        /* Missing EOC in indefinite len cons */
                        break 'next_op;
                    }
                    dp += 1;
                    if data[dp] != 0 {
                        /* Invalid length EOC */
                        break 'next_op;
                    }
                    dp += 1;
                    l = dp - tdp - 2;
                } else {
                    if dp < l && (op & ASN1_OP_END__OF != 0) {
                        datalen = l;
                        csp += 1;
                        pc = mbyte!(1) as usize;
                        continue 'next_op;
                    }
                    if dp != l {
                        /* Cons length error */
                        break 'next_op;
                    }
                    l -= tdp;
                }
                len = l;

                if op & ASN1_OP_END__ACT != 0 {
                    let act = if op & ASN1_OP_END__OF != 0 {
                        mbyte!(2)
                    } else {
                        mbyte!(1)
                    };
                    let ret = (actions[act as usize])(
                        context,
                        hdr as usize,
                        0,
                        data.as_ptr().add(tdp),
                        len,
                    );
                    if ret < 0 {
                        return ret;
                    }
                }
                pc += asn1_op_lengths(op);
                continue 'next_op;
            }

            ASN1_OP_MAYBE_ACT => {
                if flags & FLAG_LAST_MATCHED == 0 {
                    pc += asn1_op_lengths(op);
                    continue 'next_op;
                }
                // fallthrough to ACT
                let ret = (actions[mbyte!(1) as usize])(
                    context,
                    hdr as usize,
                    tag,
                    data.as_ptr().add(tdp),
                    len,
                );
                if ret < 0 {
                    return ret;
                }
                pc += asn1_op_lengths(op);
                continue 'next_op;
            }

            ASN1_OP_ACT => {
                let ret = (actions[mbyte!(1) as usize])(
                    context,
                    hdr as usize,
                    tag,
                    data.as_ptr().add(tdp),
                    len,
                );
                if ret < 0 {
                    return ret;
                }
                pc += asn1_op_lengths(op);
                continue 'next_op;
            }

            ASN1_OP_RETURN => {
                if jsp == 0 {
                    /* Jump stack underflow */
                    break 'next_op;
                }
                jsp -= 1;
                pc = jump_stack[jsp as usize] as usize;
                flags |= FLAG_MATCHED | FLAG_LAST_MATCHED;
                continue 'next_op;
            }

            _ => {
                /* Reserved opcode */
                break 'next_op;
            }
        }
    }
    EBADMSG
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::*;

    fn dec(m: &'static [u8], acts: &'static [ActionFn], data: &[u8], len: usize) -> i32 {
        let d = Asn1Decoder {
            machine: m,
            actions: acts,
        };
        // SAFETY: test-owned statics and buffers.
        unsafe { asn1_ber_decoder(&d, core::ptr::null_mut(), data, len) }
    }

    static NO_ACTS: [ActionFn; 0] = [];

    #[test]
    fn valid_seq_decodes() {
        let blob = [0x30u8, 6, 0x02, 1, 5, 0x02, 1, 9];
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &blob, blob.len()), 0);
    }

    #[test]
    fn indefinite_length_decodes() {
        let blob = [0x30u8, 0x80, 0x02, 1, 5, 0, 0];
        assert_eq!(dec(&M_INDEF, &NO_ACTS, &blob, blob.len()), 0);
    }

    #[test]
    fn jump_return_round_trip() {
        // SEQ { [0] CONS { INT } }
        let blob = [0x30u8, 5, 0xA0, 3, 0x02, 1, 5];
        assert_eq!(dec(&M_JUMP, &NO_ACTS, &blob, blob.len()), 0);
    }

    #[test]
    fn set_of_repetition() {
        let blob = [0x30u8, 6, 0x02, 1, 1, 0x02, 1, 2];
        assert_eq!(dec(&M_SETOF, &NO_ACTS, &blob, blob.len()), 0);
    }

    #[test]
    fn error_classes() {
        let blob = [0x30u8, 6, 0x02, 1, 5, 0x02, 1, 9];
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &blob, blob.len() - 1), EBADMSG);
        let badtag = [0x31u8, 4, 0x02, 1, 5, 0x02, 1, 9];
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &badtag, 8), EBADMSG); // SET not SEQ
        let longtag = [0x1fu8, 0x81, 0x02, 0x01, 5];
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &longtag, 5), EBADMSG);
        let biglen = [0x30u8, 0x83, 0x00, 0x00, 0x01, 0x02, 1, 5];
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &biglen, 8), EBADMSG);
        assert_eq!(dec(&M_OVERRUN, &NO_ACTS, &blob, blob.len()), EBADMSG);
        assert_eq!(dec(&M_CONSUNDER, &NO_ACTS, &blob, blob.len()), EBADMSG);
        assert_eq!(dec(&M_JUMPUNDER, &NO_ACTS, &blob, blob.len()), EBADMSG);
        assert_eq!(dec(&M_RESERVED, &NO_ACTS, &blob, blob.len()), EBADMSG);
        let big = vec![0u8; 65540];
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &big, 65536), EMSGSIZE);
        assert_eq!(dec(&M_SEQ, &NO_ACTS, &big, 65535), EBADMSG);
    }

    #[test]
    fn truncation_never_panics() {
        let blob = [0x30u8, 6, 0x02, 1, 5, 0x02, 1, 9];
        for cut in 0..=blob.len() {
            let r = dec(&M_SEQ, &NO_ACTS, &blob, cut);
            assert!(r == 0 || r == EBADMSG);
        }
    }

    #[test]
    fn real_x509_certificate() {
        if let Ok(cert) = std::fs::read("/tmp/testcert.der") {
            let x509 = Asn1Decoder {
                machine: &super::super::machines::X509_MACHINE,
                actions: &super::super::actions::X509_ACTIONS,
            };
            // SAFETY: test-owned statics.
            unsafe {
                assert_eq!(
                    asn1_ber_decoder(&x509, core::ptr::null_mut(), &cert, cert.len()),
                    0
                );
            }
        }
    }
}
