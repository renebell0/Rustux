pub mod port;
use port::*;

static mut D: u64 = 0;
static mut R: u32 = 0;
fn mix(v: u64) {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        D ^= v
            .wrapping_add(0x9e3779b97f4a7c15)
            .wrapping_add(D << 6)
            .wrapping_add(D >> 2);
    }
}
fn xr() -> u32 {
    // SAFETY: single-threaded harness; no concurrent access.
    unsafe {
        R ^= R << 13;
        R ^= R >> 17;
        R ^= R << 5;
        R
    }
}
pub mod actions;
pub mod machines;
use actions::*;
use machines::*;

// ---- shared action recorder (called by the per-index stubs) ----
fn act_record(act: usize, hdrlen: usize, tag: u8, value: *const u8, vlen: usize) -> i32 {
    mix(act as u64);
    mix(hdrlen as u64);
    mix(tag as u64);
    mix(vlen as u64);
    let n = vlen.min(32);
    // SAFETY: the decoder passes data[dp..dp+len]; the harness buffers are
    // large enough for every recorded case.
    unsafe {
        for i in 0..n {
            mix(*value.add(i) as u64);
        }
    }
    0
}
pub mod edge;
use edge::*;

// ---- edge machine decoder structs ----
macro_rules! edge_decoder {
    ($name:ident, $mach:ident, $acts:expr) => {
        static $name: Asn1Decoder = Asn1Decoder {
            machine: &$mach,
            actions: $acts,
        };
    };
}
static NO_ACTIONS: [ActionFn; 0] = [];
edge_decoder!(D_SEQ, M_SEQ, &NO_ACTIONS);
edge_decoder!(D_SEQOF, M_SEQOF, &NO_ACTIONS);
edge_decoder!(D_JUMP, M_JUMP, &NO_ACTIONS);
edge_decoder!(D_COND, M_COND, &NO_ACTIONS);
edge_decoder!(D_INDEF, M_INDEF, &NO_ACTIONS);
edge_decoder!(D_SETOF, M_SETOF, &NO_ACTIONS);
edge_decoder!(D_OVERRUN, M_OVERRUN, &NO_ACTIONS);
edge_decoder!(D_JUMPOVER, M_JUMPOVER, &NO_ACTIONS);
edge_decoder!(D_CONSUNDER, M_CONSUNDER, &NO_ACTIONS);
edge_decoder!(D_JUMPUNDER, M_JUMPUNDER, &NO_ACTIONS);
edge_decoder!(D_RESERVED, M_RESERVED, &NO_ACTIONS);

// SAFETY: harness-only stub; reads at most min(l,16) bytes of the
// decoder-provided slice.
unsafe extern "C" fn act0(_c: *mut u8, h: usize, t: u8, v: *const u8, l: usize) -> i32 {
    mix(0xA0);
    mix(h as u64);
    mix(t as u64);
    mix(l as u64);
    let n = l.min(16);
    for i in 0..n {
        // SAFETY: harness-owned buffer slice.
        mix(*v.add(i) as u64);
    }
    0
}
// SAFETY: harness-only stub; ignores the value pointer.
unsafe extern "C" fn act1(_c: *mut u8, h: usize, t: u8, _v: *const u8, l: usize) -> i32 {
    mix(0xA1);
    mix(h as u64);
    mix(t as u64);
    mix(l as u64);
    0
}
// SAFETY: harness-only stub; ignores the value pointer.
unsafe extern "C" fn act2(_c: *mut u8, h: usize, t: u8, _v: *const u8, l: usize) -> i32 {
    mix(0xA2);
    mix(h as u64);
    mix(t as u64);
    mix(l as u64);
    0
}
static TINY_ACTIONS: [ActionFn; 3] = [act0, act1, act2];
static D_ACT_TINY: Asn1Decoder = Asn1Decoder {
    machine: &M_ACT,
    actions: &TINY_ACTIONS,
};

static REAL_DECODERS: [Asn1Decoder; 5] = [
    Asn1Decoder {
        machine: &MSCODE_MACHINE,
        actions: &MSCODE_ACTIONS,
    },
    Asn1Decoder {
        machine: &PKCS7_MACHINE,
        actions: &PKCS7_ACTIONS,
    },
    Asn1Decoder {
        machine: &PKCS8_MACHINE,
        actions: &PKCS8_ACTIONS,
    },
    Asn1Decoder {
        machine: &X509_AKID_MACHINE,
        actions: &X509_AKID_ACTIONS,
    },
    Asn1Decoder {
        machine: &X509_MACHINE,
        actions: &X509_ACTIONS,
    },
];

fn all_machines() -> Vec<&'static Asn1Decoder> {
    vec![
        &D_SEQ,
        &D_SEQOF,
        &D_JUMP,
        &D_ACT_TINY,
        &D_COND,
        &D_INDEF,
        &D_SETOF,
        &D_OVERRUN,
        &D_JUMPOVER,
        &D_CONSUNDER,
        &D_JUMPUNDER,
        &D_RESERVED,
        &REAL_DECODERS[0],
        &REAL_DECODERS[1],
        &REAL_DECODERS[2],
        &REAL_DECODERS[3],
        &REAL_DECODERS[4],
    ]
}

fn put_tlv(b: &mut [u8], o: &mut usize, tag: u8, v: &[u8]) {
    b[*o] = tag;
    *o += 1;
    b[*o] = v.len() as u8;
    *o += 1;
    b[*o..*o + v.len()].copy_from_slice(v);
    *o += v.len();
}

#[no_mangle]
pub extern "C" fn wrap_asn1(sel: i64, n: i64, seed: i64, _spare: i64) -> i64 {
    // SAFETY: single-threaded FFI harness.
    unsafe {
        D = 0xcbf29ce484222325;
        R = (seed as u32) | 1;
    }
    mix(seed as u64);
    let ncase = if n < 0 { -(n % 16) } else { n % 16 } as i32;
    mix(sel as u64);
    mix(ncase as u32 as u64);
    let machines = all_machines();
    let nmach = machines.len();
    let mut data = vec![0u8; 70000];
    for _ in 0..ncase {
        match sel {
            0 => {
                let int5 = [5u8];
                let int300 = [0x01u8, 0x2c];
                let oid = [0x2au8, 0x86, 0x48, 0x86, 0xf7, 0x0d];
                let mut inner = [0u8; 64];
                let mut blob = [0u8; 256];
                let mut io = 0usize;
                put_tlv(&mut inner, &mut io, 0x02, &int5);
                put_tlv(&mut inner, &mut io, 0x02, &int300);
                let mut o = 0usize;
                put_tlv(&mut blob, &mut o, 0x30, &inner[..io]);
                let o0 = o;
                put_tlv(&mut blob, &mut o, 0x02, &int5);
                let o1 = o;
                put_tlv(&mut blob, &mut o, 0x30, &oid);
                let o2 = o;
                let mut seqof = [0u8; 64];
                let mut so = 0usize;
                put_tlv(&mut seqof, &mut so, 0x02, &int5);
                let mut nested = [0u8; 16];
                let mut no = 0usize;
                put_tlv(&mut nested, &mut no, 0x02, &int300);
                put_tlv(&mut seqof, &mut so, 0x30, &nested[..no]);
                let mut seqofb = [0u8; 80];
                let mut oo = 0usize;
                put_tlv(&mut seqofb, &mut oo, 0x30, &seqof[..so]);
                let o3 = oo;
                let mut indef = [0u8; 32];
                let mut io2 = 0usize;
                indef[io2] = 0x30;
                io2 += 1;
                indef[io2] = 0x80;
                io2 += 1;
                indef[io2] = 0x02;
                io2 += 1;
                indef[io2] = 0x01;
                io2 += 1;
                indef[io2] = 5;
                io2 += 1;
                indef[io2] = 0x00;
                io2 += 1;
                indef[io2] = 0x00;
                io2 += 1;
                let o4 = io2;
                let mut longf = [0u8; 32];
                let mut lo = 0usize;
                longf[lo] = 0x30;
                lo += 1;
                longf[lo] = 0x81;
                lo += 1;
                longf[lo] = 3;
                lo += 1;
                longf[lo] = 0x02;
                lo += 1;
                longf[lo] = 0x01;
                lo += 1;
                longf[lo] = 7;
                lo += 1;
                let o5 = lo;
                for m in machines.iter() {
                    // SAFETY: harness-owned static machines and buffers.
                    unsafe {
                        mix(asn1_ber_decoder(m, core::ptr::null_mut(), &blob, o0) as u64);
                        mix(
                            asn1_ber_decoder(m, core::ptr::null_mut(), &blob[o0..], o1 - o0) as u64,
                        );
                        mix(
                            asn1_ber_decoder(m, core::ptr::null_mut(), &blob[o1..], o2 - o1) as u64,
                        );
                        mix(asn1_ber_decoder(m, core::ptr::null_mut(), &seqofb, o3) as u64);
                        mix(asn1_ber_decoder(m, core::ptr::null_mut(), &indef, o4) as u64);
                        mix(asn1_ber_decoder(m, core::ptr::null_mut(), &longf, o5) as u64);
                    }
                }
            }
            1 => {
                let int5 = [5u8];
                let mut inner = [0u8; 64];
                let mut blob = [0u8; 256];
                let mut io = 0usize;
                put_tlv(&mut inner, &mut io, 0x02, &int5);
                put_tlv(&mut inner, &mut io, 0x02, &int5);
                let mut o = 0usize;
                put_tlv(&mut blob, &mut o, 0x30, &inner[..io]);
                for cut in 0..=o {
                    for m in machines.iter() {
                        // SAFETY: harness-owned buffers.
                        unsafe {
                            mix(asn1_ber_decoder(m, core::ptr::null_mut(), &blob, cut) as u64);
                        }
                    }
                }
                for pos in 0..o {
                    let mut mt = blob;
                    mt[pos] ^= (1 + xr() % 255) as u8;
                    for m in machines.iter() {
                        // SAFETY: harness-owned buffers.
                        unsafe {
                            mix(asn1_ber_decoder(m, core::ptr::null_mut(), &mt, o) as u64);
                        }
                    }
                }
            }
            2 => {
                for _ in 0..24 {
                    let dl = 1 + (xr() % 64) as usize;
                    for b in data[..dl].iter_mut() {
                        *b = xr() as u8;
                    }
                    for m in machines.iter() {
                        // SAFETY: harness-owned buffers.
                        unsafe {
                            mix(asn1_ber_decoder(m, core::ptr::null_mut(), &data, dl) as u64);
                        }
                    }
                }
            }
            _ => {
                for b in data[..65536].iter_mut() {
                    *b = 0;
                }
                // SAFETY: harness-owned buffers.
                unsafe {
                    mix(asn1_ber_decoder(&D_SEQ, core::ptr::null_mut(), &data, 65536) as u64);
                    mix(asn1_ber_decoder(&D_SEQ, core::ptr::null_mut(), &data, 65535) as u64);
                }
                let longtag = [0x1fu8, 0x81, 0x02, 0x01, 5];
                for m in machines.iter() {
                    // SAFETY: harness-owned buffers.
                    unsafe {
                        mix(asn1_ber_decoder(m, core::ptr::null_mut(), &longtag, 5) as u64);
                    }
                }
                for _ in 0..12 {
                    let dl = 1 + (xr() % 40) as usize;
                    for b in data[..dl].iter_mut() {
                        *b = xr() as u8;
                    }
                    let mi = (xr() as usize) % nmach;
                    // SAFETY: harness-owned buffers.
                    unsafe {
                        mix(
                            asn1_ber_decoder(machines[mi], core::ptr::null_mut(), &data, dl) as u64,
                        );
                    }
                }
            }
        }
    }
    // SAFETY: read of harness-local static.
    unsafe { D as i64 }
}
